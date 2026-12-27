//go:build !sidecar_http && !ios_extension

// §7.8's edge login, the front's side (R-TLS-5, D-TEAM-15, R-CTX-22, §2.8 EX8, owner decision 811): how an endpoint
// signs its visitors in through the issuer, whose word it checks against this device's own config and never takes
// alone. It serves the four sign-in audiences, members, members-device, accounts and invited.
//
//	start     a navigation with no counted session on a required route, or a signed-in visitor's whose charge
//	          grant needs another sign-in (tls_charge_bind.go): a fresh state, nonce and PKCE verifier, sealed into
//	          __Host-ur-pre (HttpOnly, Secure, SameSite=Lax, PreLoginLifetime) and bound to the audience it began
//	          under where that is accounts or invited, the state kept pending here; 302 to <issuer>/oauth/authorize
//	          with client_id and redirect_uri the origin's, scope openid, the nonce, the state and the S256
//	          challenge, which is all the issuer accepts for an origin (TEAM-M5-01); at an endpoint whose paths have
//	          audiences of their own, a program share host, the path's as ur_audience, members or accounts, which only
//	          asks: the issuer gives the narrower of it and the network's setting; under invited each of the
//	          endpoint's invites as a ur_invite, TlsInviteHash's of the origin and the email, sorted, at most
//	          InviteMaxCount, an endpoint holding more signing no one in (503); where the endpoint's visitors pay,
//	          its mode as ur_visitor_pays, ask or required (QD-1712); and prompt=consent where the front asks for
//	          accept_charge again, so the issuer shows its consent though a remembered sign-in would skip it
//	callback  GET /.well-known/ur/callback: the counted pre-cookie opens under the endpoint's audience and its state
//	          is the query's and still pending, then leaves the pending set, so a copied pre-cookie never completes
//	          twice; the code redeems at <issuer>/oauth/token for an ID token, which must verify under the issuer's id-
//	          key set, both halves of its PS256+ML-DSA-65 pair and no other alg (token_pair.go; D-TEAM-43), with iss
//	          the issuer, aud the origin alone, the nonce the cookie's, and a live exp no further than
//	          IdTokenMaxLifetime past iat; then by the audience:
//	          members, members-device  network_id this network, sub a member this config holds now, ur_user_id the
//	                    member's required user id (QD-2171), network_name where the issuer names one
//	          accounts, invited  network_id the visitor's own network, whichever it is, sub the visitor's user,
//	                    network_name that network's, and ur_client_id the client that signed in where it names one
//	          paths with audiences of their own  the token's signed ur_audience is the one the path the visitor began
//	                    at takes now, whatever was asked, or the login is refused
//	          the token response's charge_grant, where it carries one, is kept in the session for the charge binds
//	          (tls_charge_bind.go) within ChargeGrantMaxByteCount, and a longer or malformed one is dropped and
//	          counted (chargeGrantDropCount); then __Host-ur-session (HttpOnly, Secure, SameSite=Lax, 12 h), in parts
//	          where a pair-signed grant takes it past one cookie's 4 KiB (tls_session.go), and 302
//	          back to where the visitor began, or under members-device no session yet: the device step begins
//	          (tls_members_device.go). A visitor who declined at the issuer (access_denied) gets 403, and where the
//	          endpoint's visitors must pay the top-up page (§13.7's visitors-pay row: a visitor who refuses gets it)
//
// The login path and the callback are the front's (/.well-known/ur/), so neither reaches the local service. An origin
// is https://<sni>, with :<port> where the endpoint's port is not 443 and never :443, which is how the issuer takes
// each of tlsedge's four ports (QD-723): every endpoint is its own origin, client and audience, so a code, an ID
// token, a pending login and a session of the host's 443 endpoint count for nothing on its 8443 one, or the reverse.
// With no issuer set every login answers 503. Every request states the endpoint's visitors-pay mode as this device's
// grant holds it, which an issuer reads only where it holds no grant, on Community (§13.7, D-TLS-16; QD-1712), and
// ignores where it holds one, so a Pro or Team front's statement loosens nothing the grant says.
//
// Nothing here logs a code, a token, a grant, a cookie, a state, an invite, a hash or a name (I-7, I-13). Safe for
// concurrent use.

package sidecar

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The issuer's routes the front calls (TEAM-M5-01), the callback's path, and the JWS a front takes.
const (
	tlsEdgeLoginCallbackPath  = "/.well-known/ur/callback"
	tlsEdgeLoginAuthorizePath = "/oauth/authorize"
	tlsEdgeLoginTokenPath     = "/oauth/token"
	tlsEdgeLoginJwksPath      = "/.well-known/ur/id-jwks.json"
	tlsEdgeLoginScope         = "openid"
	tlsEdgeLoginKidPrefix     = "id-"
	tlsEdgeLoginAlg           = TokenPairAlg
	// https's own port, which an origin never writes: the issuer takes 443 bare alone (QD-723).
	tlsEdgeLoginBarePort = 443
	// The authorize request's repeated parameter carrying an invited endpoint's invite hashes
	// (tls-signin-plan-invite-identity).
	tlsEdgeLoginInviteParameter = "ur_invite"
	// The authorize request's statement of the endpoint's visitors-pay mode, ask or required, left out for off
	// (QD-1712, which the issuer's track T55 reads by the same name).
	tlsEdgeLoginVisitorPaysParameter = "ur_visitor_pays"
	// The authorize request's audience of the path the visitor began at, where the endpoint's paths have their own, and
	// the ID token's claim of the audience it was made for. The words are the issuer's.
	tlsEdgeLoginAudienceParameter = "ur_audience"
	tlsEdgeLoginAudienceMembers   = "members"
	tlsEdgeLoginAudienceAccounts  = "accounts"
	// OpenID Connect's prompt, whose consent has the issuer ask again though a remembered sign-in covers the request.
	tlsEdgeLoginPromptParameter = "prompt"
	tlsEdgeLoginPromptConsent   = "consent"
	// OAuth's error (RFC 6749 §4.1.2.1) for a visitor who declined, which the issuer's consent page sends back.
	tlsEdgeLoginErrorParameter    = "error"
	tlsEdgeLoginErrorAccessDenied = "access_denied"
)

var (
	// The ID token, the code's redemption or the key set did not check out. It names nothing it read.
	errTlsEdgeLogin = errors.New("tls edge login refused")
)

// One front's edge login.
type tlsEdgeLogin struct {
	front     *TlsFront
	issuerUrl string
	client    *http.Client

	stateLock sync.Mutex
	// each pending login's state, as base64url, to when it ends
	pendingStates map[string]time.Time
	// the issuer's id- keys by kid and when they were read
	jwksKeys     map[string]*TokenPairPublicKey
	jwksReadTime time.Time
	// when the issuer last gave no set, the zero time once it gave one since
	jwksFailTime time.Time
	// closed as the read of the key set under way ends, whatever came of it; nil while none is
	jwksReading chan struct{}

	// the token responses' charge grants dropped, past ChargeGrantMaxByteCount or malformed
	chargeGrantDropCount atomic.Uint64
}

// Whether an audience signs its visitors in through the issuer.
func tlsEdgeLoginAudience(audience protocol.AclAudience) bool {
	switch audience {
	case protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE,
		protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED:
		return true
	}
	return false
}

// What a pending login's cookie binds beyond its name, network and origin (tls_session.go): the audience it began
// under where that is accounts or invited, and under invited the digest of the invite list it sent, so a login
// completes only under the audience and the list it began under; nothing for members and members-device, as before.
func tlsEdgeLoginPreBinding(audience protocol.AclAudience, inviteDigest [tlsInviteDigestByteCount]byte) string {
	switch audience {
	case protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS:
		return "accounts"
	case protocol.AclAudience_ACL_AUDIENCE_INVITED:
		return "invited\x00" + string(inviteDigest[:])
	}
	return ""
}

// The word ur_audience says for a path's audience, members or accounts.
func tlsEdgeLoginPathAudience(audience protocol.AclAudience) string {
	if audience == protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS {
		return tlsEdgeLoginAudienceAccounts
	}
	return tlsEdgeLoginAudienceMembers
}

// A login against issuerUrl, through client or a client of its own, its TLS held to §6.9's rule, as the issuer is
// URnetwork's and what goes to it signs a visitor in.
func newTlsEdgeLogin(front *TlsFront, issuerUrl string, client *http.Client) *tlsEdgeLogin {
	if client == nil {
		client = &http.Client{Transport: newServiceHttpTransport(serviceKeyExchangeGroups(nil))}
	}
	return &tlsEdgeLogin{
		front:         front,
		issuerUrl:     strings.TrimSuffix(issuerUrl, "/"),
		client:        HttpClientWithoutRedirects(client),
		pendingStates: map[string]time.Time{},
		jwksKeys:      map[string]*TokenPairPublicKey{},
	}
}

// The origin a connection's visitors are at: the issuer's client_id, the ID token's aud, and what its sessions and
// pending logins are sealed to, so a session counts on its own origin alone (D-TEAM-15), never on another port of the
// host, though cookies do not tell ports apart. The port is the target name's, one of tlsedge's four by the name's
// grammar (ParseSocketName), written unless it is 443.
func tlsEdgeLoginOrigin(conn *TlsFrontConn) string {
	return tlsEdgeLoginOriginFor(conn.ServerName(), conn.front.target.port())
}

// The same canonical HTTPS origin for a configured listener or custom name.
func tlsEdgeLoginOriginFor(serverName string, port uint16) string {
	origin := "https://" + serverName
	if port != tlsEdgeLoginBarePort {
		origin += ":" + strconv.Itoa(int(port))
	}
	return origin
}

// Where the visitor returns after login: the request's own path and query, unless it is too long, not a plain path,
// or the front's, which return to /.
func tlsEdgeLoginReturnPath(r *http.Request, maxByteCount int) string {
	returnPath := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		returnPath += "?" + r.URL.RawQuery
	}
	switch {
	case maxByteCount < len(returnPath), !strings.HasPrefix(returnPath, "/"), strings.HasPrefix(returnPath, "//"),
		strings.HasPrefix(returnPath, "/\\"), tlsHttpFrontPath(r.URL.Path):
		return "/"
	}
	return returnPath
}

// The decoded path of a return path, "/" for one that does not parse.
func tlsEdgeLoginPathOf(returnPath string) string {
	parsed, err := url.ParseRequestURI(returnPath)
	if err != nil {
		return "/"
	}
	return parsed.Path
}

// Sends a navigation of grant's endpoint to the issuer (see the file header): one with no counted session on a
// required route, or a signed-in visitor's whose charge grant needs another sign-in, askConsent where the issuer must
// ask for accept_charge again (prompt=consent).
func (self *tlsEdgeLogin) start(w http.ResponseWriter, r *http.Request, conn *TlsFrontConn, grant *TlsPublishGrant, askConsent bool) {
	if self.issuerUrl == "" || grant == nil || !tlsEdgeLoginAudience(grant.Audience) {
		tlsHttpAnswer(w, http.StatusServiceUnavailable)
		return
	}
	now := self.front.clock.Now()
	origin := tlsEdgeLoginOrigin(conn)
	returnPath := tlsEdgeLoginReturnPath(r, self.front.settings.ReturnPathMaxByteCount)
	// the path the callback will read the audience of again
	grant, paths := self.front.pathGrant(grant, tlsEdgeLoginPathOf(returnPath))
	inviteHashes := []string{}
	inviteDigest := [tlsInviteDigestByteCount]byte{}
	if grant.Audience == protocol.AclAudience_ACL_AUDIENCE_INVITED {
		invites := self.front.endpointRules().Invites
		if self.front.settings.InviteMaxCount < len(invites) {
			// a list the issuer would not take whole signs no one in, rather than some of it
			tlsHttpAnswer(w, http.StatusServiceUnavailable)
			return
		}
		for _, invite := range invites {
			inviteHashes = append(inviteHashes, TlsInviteHash(origin, invite))
		}
		slices.Sort(inviteHashes)
		inviteDigest = tlsInviteListDigest(origin, invites)
	}
	preLogin := &tlsPreLogin{
		expireTime: now.Add(self.front.settings.PreLoginLifetime),
		returnPath: returnPath,
	}
	for _, random := range [][]byte{preLogin.state[:], preLogin.nonce[:], preLogin.verifier[:]} {
		if _, err := cryptorand.Read(random); err != nil {
			tlsHttpAnswer(w, http.StatusServiceUnavailable)
			return
		}
	}
	value, err := self.front.sessions.sealPreLogin(origin, tlsEdgeLoginPreBinding(grant.Audience, inviteDigest), preLogin)
	if err != nil {
		tlsHttpAnswer(w, http.StatusServiceUnavailable)
		return
	}
	state := base64.RawURLEncoding.EncodeToString(preLogin.state[:])
	nonce := base64.RawURLEncoding.EncodeToString(preLogin.nonce[:])
	verifier := base64.RawURLEncoding.EncodeToString(preLogin.verifier[:])
	challenge := sha256.Sum256([]byte(verifier))
	self.addPending(state, preLogin.expireTime, now)

	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {origin},
		"redirect_uri":          {origin + tlsEdgeLoginCallbackPath},
		"scope":                 {tlsEdgeLoginScope},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	if 0 < len(inviteHashes) {
		query[tlsEdgeLoginInviteParameter] = inviteHashes
	}
	if paths {
		query.Set(tlsEdgeLoginAudienceParameter, tlsEdgeLoginPathAudience(grant.Audience))
	}
	if visitorPays := tlsEdgeLoginVisitorPays(grant.VisitorPays); visitorPays != "" {
		query.Set(tlsEdgeLoginVisitorPaysParameter, visitorPays)
	}
	if askConsent {
		query.Set(tlsEdgeLoginPromptParameter, tlsEdgeLoginPromptConsent)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     tlsPreLoginCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   int(self.front.settings.PreLoginLifetime / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Location", self.issuerUrl+tlsEdgeLoginAuthorizePath+"?"+query.Encode())
	w.WriteHeader(http.StatusFound)
}

// The ur_visitor_pays a grant's visitors-pay mode states (QD-1712): ask or required, the words a charge grant's
// visitor_pays claim takes; "" for off, which the request leaves out, and for a mode this build does not name.
func tlsEdgeLoginVisitorPays(visitorPays protocol.AclVisitorPays) string {
	switch visitorPays {
	case protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK:
		return TlsChargeVisitorPaysAsk
	case protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED:
		return TlsChargeVisitorPaysRequired
	}
	return ""
}

// Records state as pending until expireTime, dropping what ended, and the oldest past PendingLoginMaxCount.
func (self *tlsEdgeLogin) addPending(state string, expireTime time.Time, now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for pendingState, pendingExpireTime := range self.pendingStates {
		if !now.Before(pendingExpireTime) {
			delete(self.pendingStates, pendingState)
		}
	}
	for self.front.settings.PendingLoginMaxCount <= len(self.pendingStates) {
		oldestState := ""
		oldestExpireTime := time.Time{}
		for pendingState, pendingExpireTime := range self.pendingStates {
			if oldestState == "" || pendingExpireTime.Before(oldestExpireTime) {
				oldestState = pendingState
				oldestExpireTime = pendingExpireTime
			}
		}
		delete(self.pendingStates, oldestState)
	}
	self.pendingStates[state] = expireTime
}

// Takes state out of the pending set: true once, while it is live.
func (self *tlsEdgeLogin) takePending(state string, now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	expireTime, ok := self.pendingStates[state]
	delete(self.pendingStates, state)
	return ok && now.Before(expireTime)
}

// GET /.well-known/ur/callback (see the file header), under a grant of a sign-in audience alone.
func (self *tlsEdgeLogin) callback(w http.ResponseWriter, r *http.Request, conn *TlsFrontConn, view *tlsHttpSessionView) {
	if r.Method != http.MethodGet {
		tlsHttpAnswer(w, http.StatusMethodNotAllowed)
		return
	}
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Referrer-Policy", "no-referrer")
	now := self.front.clock.Now()
	grant := self.front.audience.grant(protocol.AclAppMode_ACL_APP_MODE_HTTP, now)
	if grant == nil || self.issuerUrl == "" || !tlsEdgeLoginAudience(grant.Audience) {
		tlsHttpAnswer(w, http.StatusNotFound)
		return
	}
	origin := tlsEdgeLoginOrigin(conn)
	inviteDigest := [tlsInviteDigestByteCount]byte{}
	if grant.Audience == protocol.AclAudience_ACL_AUDIENCE_INVITED {
		inviteDigest = tlsInviteListDigest(origin, self.front.endpointRules().Invites)
	}
	preLogin := self.front.sessions.openPreLogin(view.preLogin, origin, tlsEdgeLoginPreBinding(grant.Audience, inviteDigest), now)
	if _, paths := self.front.pathGrant(grant, ""); paths && preLogin == nil {
		// it began under either of the endpoint's audiences, and says which path at
		preLogin = self.front.sessions.openPreLogin(view.preLogin, origin, tlsEdgeLoginPreBinding(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, inviteDigest), now)
	}
	query := r.URL.Query()
	state := query.Get("state")
	if preLogin == nil || subtle.ConstantTimeCompare([]byte(state), []byte(base64.RawURLEncoding.EncodeToString(preLogin.state[:]))) != 1 ||
		!self.takePending(state, now) {
		tlsHttpAnswer(w, http.StatusBadRequest)
		return
	}
	// the pre-cookie is spent whatever follows
	http.SetCookie(w, &http.Cookie{Name: tlsPreLoginCookieName, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	code := query.Get("code")
	if code == "" {
		if grant.VisitorPays == protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED && query.Get(tlsEdgeLoginErrorParameter) == tlsEdgeLoginErrorAccessDenied {
			self.front.charges.serveTopUp(w, r, http.StatusPaymentRequired, preLogin.returnPath)
			return
		}
		tlsHttpAnswer(w, http.StatusForbidden)
		return
	}
	answer, err := self.redeem(r.Context(), origin, code, base64.RawURLEncoding.EncodeToString(preLogin.verifier[:]))
	if err != nil {
		tlsHttpAnswer(w, http.StatusBadGateway)
		return
	}
	claims, err := self.verify(r.Context(), answer.idToken, origin, base64.RawURLEncoding.EncodeToString(preLogin.nonce[:]), now)
	if err != nil {
		tlsHttpAnswer(w, http.StatusForbidden)
		return
	}
	// the audience the path takes now, which the token must have been made for: never the one asked for or begun under
	grant, paths := self.front.pathGrant(grant, tlsEdgeLoginPathOf(preLogin.returnPath))
	if paths && claims.UrAudience != tlsEdgeLoginPathAudience(grant.Audience) {
		tlsHttpAnswer(w, http.StatusForbidden)
		return
	}
	session, err := self.sessionOf(claims, grant.Audience, inviteDigest, now)
	if err != nil {
		tlsHttpAnswer(w, http.StatusForbidden)
		return
	}
	session.chargeGrant = self.chargeGrantOf(answer.chargeGrant)
	if grant.Audience == protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE {
		// the member is known; the session waits for a consented device's statement
		self.front.device.begin(w, origin, session, preLogin.returnPath, now)
		return
	}
	if _, err := cryptorand.Read(session.sessionId[:]); err != nil {
		tlsHttpAnswer(w, http.StatusServiceUnavailable)
		return
	}
	value, err := self.front.sessions.sealSession(origin, session)
	if err != nil {
		tlsHttpAnswer(w, http.StatusServiceUnavailable)
		return
	}
	// in parts, since a pair-signed charge grant passes one cookie's 4 KiB (tls_session.go)
	self.front.settings.sessionCookies().set(w, r, value, int(self.front.settings.SessionLifetime/time.Second))
	header.Set("Location", preLogin.returnPath)
	w.WriteHeader(http.StatusFound)
}

// The session claims, verified, sign the visitor in to under audience at now (see the file header): its kind, whom it
// names and their network, without its id or charge grant yet; errTlsEdgeLogin for claims that do not fit the audience.
// An invited session binds inviteDigest, the list its login began and ended against.
func (self *tlsEdgeLogin) sessionOf(claims *tlsEdgeIdTokenClaims, audience protocol.AclAudience, inviteDigest [tlsInviteDigestByteCount]byte, now time.Time) (*tlsSession, error) {
	settings := self.front.settings
	networkId, err := ParseId(claims.NetworkId)
	if err != nil || networkId == (Id{}) {
		return nil, errTlsEdgeLogin
	}
	subjectId, err := ParseId(claims.Subject)
	if err != nil || subjectId == (Id{}) {
		return nil, errTlsEdgeLogin
	}
	if settings.NetworkNameMaxByteCount < len(claims.NetworkName) || !utf8.ValidString(claims.NetworkName) ||
		strings.IndexFunc(claims.NetworkName, unicode.IsControl) != -1 {
		return nil, errTlsEdgeLogin
	}
	session := &tlsSession{
		networkId:   networkId,
		networkName: claims.NetworkName,
		issueTime:   now,
		expireTime:  now.Add(settings.SessionLifetime),
	}
	switch audience {
	case protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE:
		// a member of this network, which this config holds now (§2.8 EX8)
		if networkId != self.front.networkId || !self.front.policy.MemberActive(subjectId, now) {
			return nil, errTlsEdgeLogin
		}
		session.kind = tlsSessionKindMembers
		session.memberId = subjectId
		if session.userId, err = ParseId(claims.UrUserId); err != nil || session.userId == (Id{}) {
			return nil, errTlsEdgeLogin
		}
	case protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED:
		// the visitor's own network, whichever it is: the issuer admitted the account for this origin
		if claims.NetworkName == "" {
			return nil, errTlsEdgeLogin
		}
		session.kind = tlsSessionKindAccount
		session.userId = subjectId
		session.audience = audience
		if claims.UrClientId != "" {
			if session.clientId, err = ParseId(claims.UrClientId); err != nil || session.clientId == (Id{}) {
				return nil, errTlsEdgeLogin
			}
		}
		if audience == protocol.AclAudience_ACL_AUDIENCE_INVITED {
			session.inviteDigest = inviteDigest
		}
	default:
		return nil, errTlsEdgeLogin
	}
	return session, nil
}

// The charge grant the token response carried, kept where it is a compact JWS within ChargeGrantMaxByteCount; "" for
// none, and for one past the bound or malformed, which is dropped and counted. The front cannot verify it, which is
// tlsedge's at the bind (owner decision 812), so it holds it opaque.
func (self *tlsEdgeLogin) chargeGrantOf(chargeGrant string) string {
	if chargeGrant == "" {
		return ""
	}
	if self.front.settings.ChargeGrantMaxByteCount < len(chargeGrant) || !tlsEdgeLoginCompactJws(chargeGrant) {
		self.chargeGrantDropCount.Add(1)
		return ""
	}
	return chargeGrant
}

// Whether text has a compact JWS's shape: three parts of base64url's alphabet, each part not empty.
func tlsEdgeLoginCompactJws(text string) bool {
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for i := 0; i < len(part); i += 1 {
			c := part[i]
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// The issuer's answer to one call, bounded, within IssuerRequestTimeout on the clock.
func (self *tlsEdgeLogin) call(ctx context.Context, request func(ctx context.Context) (*http.Request, error)) ([]byte, error) {
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.front.clock.AfterFunc(self.front.settings.IssuerRequestTimeout, cancel)
	defer stop()
	httpRequest, err := request(callCtx)
	if err != nil {
		return nil, errTlsEdgeLogin
	}
	response, err := self.client.Do(httpRequest)
	if err != nil {
		return nil, errTlsEdgeLogin
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, self.front.settings.IssuerResponseMaxByteCount+1))
	if err != nil || response.StatusCode != http.StatusOK || self.front.settings.IssuerResponseMaxByteCount < int64(len(body)) {
		return nil, errTlsEdgeLogin
	}
	return body, nil
}

// What a code's redemption answers the front: the ID token, and the charge grant where consent took accept_charge
// (owner decision 812), "" for none or one that is no string.
type tlsEdgeTokenAnswer struct {
	idToken     string
	chargeGrant string
}

// Redeems code with its verifier for the ID token and any charge grant (TEAM-M5-01's ExchangeEdgeCode).
func (self *tlsEdgeLogin) redeem(ctx context.Context, origin string, code string, verifier string) (*tlsEdgeTokenAnswer, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {origin},
		"code":          {code},
		"redirect_uri":  {origin + tlsEdgeLoginCallbackPath},
		"code_verifier": {verifier},
	}
	body, err := self.call(ctx, func(ctx context.Context) (*http.Request, error) {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.issuerUrl+tlsEdgeLoginTokenPath, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, err
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return request, nil
	})
	if err != nil {
		return nil, err
	}
	answer := struct {
		IdToken     string          `json:"id_token"`
		ChargeGrant json.RawMessage `json:"charge_grant"`
	}{}
	if err := json.Unmarshal(body, &answer); err != nil || answer.IdToken == "" {
		return nil, errTlsEdgeLogin
	}
	tokenAnswer := &tlsEdgeTokenAnswer{idToken: answer.IdToken}
	if len(answer.ChargeGrant) != 0 {
		chargeGrant := ""
		if json.Unmarshal(answer.ChargeGrant, &chargeGrant) != nil {
			// a grant that is no string is malformed: dropped and counted, as chargeGrantOf drops one
			self.chargeGrantDropCount.Add(1)
		}
		tokenAnswer.chargeGrant = chargeGrant
	}
	return tokenAnswer, nil
}

// The id- key kid names, reading the issuer's key set when it is older than JwksLifetime or lacks kid, which a set read
// less than JwksRefetchMinInterval ago is not read again for. Nil when no such key is known.
//
// The code this visitor signed in with is spent by now, so no answer may rest on another visitor's read. One that comes
// while the set is being read waits for that read, and where it failed, its visitor gone say, reads the set itself. A
// read that failed holds no one whose key is unknown off the next: each follows a code the issuer redeemed. One whose key
// is held signs in with it for JwksRefetchMinInterval after such a read, for the next would keep it waiting only to give
// the same key.
func (self *tlsEdgeLogin) key(ctx context.Context, kid string, now time.Time) *TokenPairPublicKey {
	for waited := false; ; waited = true {
		key, reading, lead := self.jwksStep(kid, now, waited)
		if lead {
			return self.readJwks(ctx, kid, now, key, reading)
		}
		if reading == nil {
			return key
		}
		testHookBarrier("tls.edge_login_jwks_wait", "")
		select {
		case <-reading:
		case <-ctx.Done():
			return key
		}
	}
}

// What key does next for kid at now: answers the key held, nil for none, with no channel; waits for the read whose
// channel it gives; or, lead true, reads the set and closes the channel it gives. A caller that waited once reads for
// itself, so it waits for at most two reads.
func (self *tlsEdgeLogin) jwksStep(kid string, now time.Time, waited bool) (key *TokenPairPublicKey, reading chan struct{}, lead bool) {
	settings := self.front.settings
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key = self.jwksKeys[kid]
	useTime := settings.JwksRefetchMinInterval
	if key != nil {
		useTime = settings.JwksLifetime
	}
	switch {
	case !self.jwksReadTime.IsZero() && now.Before(self.jwksReadTime.Add(useTime)):
		return key, nil, false
	case key != nil && !self.jwksFailTime.IsZero() && now.Before(self.jwksFailTime.Add(settings.JwksRefetchMinInterval)):
		return key, nil, false
	case self.jwksReading != nil && !waited:
		return key, self.jwksReading, false
	}
	self.jwksReading = make(chan struct{})
	return key, self.jwksReading, true
}

// Reads the issuer's key set and answers kid's key from it, or held, the key known before, where the issuer gives no
// set. reading closes as it ends, so whoever waits on it looks again. Two reads may run beside each other, and the set of
// the one that began first never takes the place of the other's.
func (self *tlsEdgeLogin) readJwks(ctx context.Context, kid string, now time.Time, held *TokenPairPublicKey, reading chan struct{}) *TokenPairPublicKey {
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.jwksReading == reading {
			self.jwksReading = nil
		}
		close(reading)
	}()
	body, err := self.call(ctx, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, self.issuerUrl+tlsEdgeLoginJwksPath, nil)
	})
	keys := map[string]*TokenPairPublicKey(nil)
	if err == nil {
		keys, err = tlsEdgeLoginParseJwks(body)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		if ctx.Err() == nil && self.jwksReadTime.Before(now) {
			// the issuer's failure, and not that of a visitor who left
			self.jwksFailTime = now
		}
		return held
	}
	if !now.Before(self.jwksReadTime) {
		self.jwksKeys, self.jwksReadTime, self.jwksFailTime = keys, now, time.Time{}
	}
	return keys[kid]
}

// The PS256+ML-DSA-65 pairs of the id- set in a JWKS, each under its own thumbprint's kid: every other key, an ES256
// one among them, is left out.
func tlsEdgeLoginParseJwks(body []byte) (map[string]*TokenPairPublicKey, error) {
	jwks := struct {
		Keys []*TokenPairJwk `json:"keys"`
	}{}
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, errTlsEdgeLogin
	}
	keys := map[string]*TokenPairPublicKey{}
	for _, jwk := range jwks.Keys {
		if jwk == nil || !strings.HasPrefix(jwk.Kid, tlsEdgeLoginKidPrefix) {
			continue
		}
		key, err := jwk.PublicKey(tlsEdgeLoginKidPrefix)
		if err != nil {
			continue
		}
		keys[jwk.Kid] = key
	}
	return keys, nil
}

// The ID token's claims a front reads.
type tlsEdgeIdTokenClaims struct {
	Issuer    string          `json:"iss"`
	Subject   string          `json:"sub"`
	Audience  json.RawMessage `json:"aud"`
	ExpiresAt int64           `json:"exp"`
	IssuedAt  int64           `json:"iat"`
	Nonce     string          `json:"nonce"`
	NetworkId string          `json:"network_id"`
	// the visitor's network's name, under every audience since tls-signin-issuer
	NetworkName string `json:"network_name"`
	// members and members-device: the member's user, since tls-signin-issuer
	UrUserId string `json:"ur_user_id"`
	// accounts and invited: the client that signed in, absent for none
	UrClientId string `json:"ur_client_id"`
	// an endpoint whose paths have audiences of their own: the audience the token was made for, members or accounts
	UrAudience string `json:"ur_audience"`
}

// The ID token's claims, once its signature and every claim but those the audience reads check out for origin and
// nonce at now (see the file header). Whom it names is sessionOf's to check, and the member's standing the caller's.
func (self *tlsEdgeLogin) verify(ctx context.Context, idToken string, origin string, nonce string, now time.Time) (*tlsEdgeIdTokenClaims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, errTlsEdgeLogin
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errTlsEdgeLogin
	}
	header := struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != tlsEdgeLoginAlg || !strings.HasPrefix(header.Kid, tlsEdgeLoginKidPrefix) {
		return nil, errTlsEdgeLogin
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != TokenPairSignatureByteCount {
		return nil, errTlsEdgeLogin
	}
	key := self.key(ctx, header.Kid, now)
	if key == nil {
		return nil, errTlsEdgeLogin
	}
	if VerifyTokenPair(key, []byte(parts[0]+"."+parts[1]), signature) != nil {
		return nil, errTlsEdgeLogin
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errTlsEdgeLogin
	}
	claims := &tlsEdgeIdTokenClaims{}
	if err := json.Unmarshal(payload, claims); err != nil {
		return nil, errTlsEdgeLogin
	}
	if err := tlsEdgeLoginCheckClaims(claims, self.issuerUrl, origin, nonce, now, self.front.settings); err != nil {
		return nil, err
	}
	return claims, nil
}

// Whether claims' issuer, audience, nonce and times check out (see the file header): every audience's checks.
func tlsEdgeLoginCheckClaims(claims *tlsEdgeIdTokenClaims, issuer string, origin string, nonce string, now time.Time, settings *TlsFrontSettings) error {
	audiences := []string{}
	single := ""
	if json.Unmarshal(claims.Audience, &single) == nil {
		audiences = append(audiences, single)
	} else if json.Unmarshal(claims.Audience, &audiences) != nil {
		return errTlsEdgeLogin
	}
	if len(audiences) != 1 || audiences[0] != origin || claims.Issuer != issuer {
		return errTlsEdgeLogin
	}
	if claims.Nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 {
		return errTlsEdgeLogin
	}
	expireTime := time.Unix(claims.ExpiresAt, 0)
	issueTime := time.Unix(claims.IssuedAt, 0)
	if claims.ExpiresAt == 0 || claims.IssuedAt == 0 || !now.Before(expireTime.Add(settings.IdTokenClockSkew)) ||
		now.Add(settings.IdTokenClockSkew).Before(issueTime) || settings.IdTokenMaxLifetime < expireTime.Sub(issueTime) {
		return errTlsEdgeLogin
	}
	return nil
}

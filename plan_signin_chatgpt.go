//go:build !ios_extension && !sidecar_http

// Signing in to ChatGPT (DESIGN-COMPUTE §30.5's steps 1, 2, 4 and 5; R-PLAN-1, D-PLAN-1; PLAN-M12-05; QD-1777), as
// OpenAI documents Sign in with ChatGPT for other apps: the person signs in on OpenAI's page in their own browser, OpenAI
// issues a client for this app and this person at the first sign-in, and the redirect lands on the device. The checks
// every sign-in makes first are plan_signin.go's.
//
//	platform   a computer and a phone take the loopback (oauth_loopback.go: 127.0.0.1 on a random port, never a
//	           URnetwork host), the one return address OpenAI takes for the use of a plan; on a phone its page goes on to
//	           the app's private-use scheme, with nothing of the sign-in in it. ur.io's page has no address of its own on
//	           the device, so it starts no ChatGPT sign-in (QD-1777) and the js legs refuse it
//	client     the first sign-in names the plans line's client (OpenAI's dynamic one) and this app's name; the redirect
//	           names the client OpenAI issued, which the device keeps for the account (plan_known.go) and names at each
//	           later sign-in, with the account as a hint unless the person asked for another
//	host id    this device's, a UUID it makes once (plan_known.go), named at every sign-in
//	request    in memory: a PKCE verifier and its S256 challenge, a state and a nonce, each used once, kept at most the
//	           flow's life (ConnectRequest); the scopes and the API the plans line names
//	redirect   its scheme, host and path the flow's own; state the flow's, compared in constant time, then spent, the flow
//	           ending at its first redirect whatever it holds; RFC 9207's iss the issuer where present, and required where
//	           the company's metadata says it sends one; a client other than the one known here refused, and a first
//	           sign-in that names none; an error ends the flow with its code alone, never the company's description, which
//	           its page wrote (TestPlanErrorDescriptionNeverShown)
//	exchange   the code, the verifier, the redirect and the API at the token endpoint, from the device, by the plan's
//	           exit; the ID token's signature, iss, aud, nonce and sub checked, then the login kept (plan_signin.go)
//
// Safe for concurrent use. The flow's state and any held answer are
// guarded separately. No state lock spans a network call.

package sidecar

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// The names OpenAI's sign-in for other apps adds to OpenID Connect's, and OpenID Connect's own scope: identifiers.
const (
	planAuthorizeHostIdName   = "ext_agent_host_id"
	planAuthorizeNameHintName = "agent_name_hint"
	planResourceName          = "resource"
	planOpenIdScope           = "openid"
)

// A private-use URI scheme (RFC 8252 section 7.1, RFC 3986 section 3.1) with a dot, as reverse domain names are.
var planAppSchemePattern = &lazyRegexp{expression: `^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+$`}

// One ChatGPT sign-in: see the file header.
type PlanSigninBrowser struct {
	core      planSigninCore
	request   *ConnectRequest
	redirect  *url.URL
	loopback  *ConnectLoopback
	authorize string
	// the client a sign-in here named before for this account; "" where OpenAI issues one with this redirect
	knownClientId string
	hostId        string
	// closed by Close, which ends a Wait
	ended chan struct{}

	stateLock sync.Mutex
	done      bool
	closed    bool
}

// Begins the person's ChatGPT sign-in, refusing before any network what plan_signin.go's rows refuse: the caller opens
// AuthorizationUrl in the system browser, then calls Wait, and Close in every case.
func (self *PlanSignin) BeginBrowser(ctx context.Context, args *PlanSigninArgs) (*PlanSigninBrowser, error) {
	if args != nil && modelEgressInPage {
		// ur.io uses a ChatGPT login made in an app or with ur (QD-1777)
		return nil, fmt.Errorf("%w: ur.io starts no ChatGPT sign-in: sign in in an app or with ur", ErrPlanSigninPlatform)
	}
	start, err := self.start(ctx, args, PlanSignInBrowser)
	if err != nil {
		return nil, err
	}
	definition := start.definition
	if start.discovery.AuthorizationEndpoint == "" || start.discovery.RevocationEndpoint == "" {
		return nil, fmt.Errorf("%w: missing authorization or revocation endpoint", ErrPlanDiscovery)
	}
	flow := &PlanSigninBrowser{core: planSigninCore{signin: self, start: start}, ended: make(chan struct{})}
	ok := false
	defer func() {
		if !ok {
			flow.Close()
		}
	}()
	var returns *url.URL
	switch start.me.Platform {
	case DeviceSealPlatformDesktop:
		if args.AppScheme != "" {
			return nil, fmt.Errorf("%w: a computer's sign-in returns through its loopback alone", ErrPlanSigninPlatform)
		}
	case DeviceSealPlatformIos, DeviceSealPlatformAndroid:
		if !planAppSchemePattern.MatchString(args.AppScheme) {
			return nil, fmt.Errorf("%w: a phone's sign-in needs the app's private-use scheme to come back to it", ErrPlanSigninPlatform)
		}
		// scheme:/cb/<plan>, with no authority, so it names no host (RFC 8252 section 7.1)
		returns = &url.URL{Scheme: args.AppScheme, Path: serviceRedirectPathPrefix + definition.Id, OmitHost: true}
	default:
		return nil, fmt.Errorf("%w: a platform this build does not sign in on", ErrPlanSigninPlatform)
	}
	if flow.loopback, err = NewConnectLoopback(definition.Id, self.oauth()); err != nil {
		return nil, err
	}
	if returns != nil {
		flow.loopback.ReturnTo(returns)
	}
	if flow.redirect, err = url.Parse(flow.loopback.RedirectUri()); err != nil {
		return nil, err
	}
	if flow.hostId, err = self.store.known.hostId(); err != nil {
		return nil, err
	}
	hint := ""
	if !args.Another {
		accounts, err := self.store.known.accounts(definition.Id)
		if err != nil {
			return nil, err
		}
		if len(accounts) != 0 && serviceClientPattern.MatchString(accounts[0].ClientId) {
			flow.knownClientId = accounts[0].ClientId
			if strings.Contains(accounts[0].Name, "@") {
				hint = accounts[0].Name
			}
		}
	}
	if flow.request, err = newConnectRequest(self.oauth(), self.clock.Now()); err != nil {
		return nil, err
	}
	authorization, err := url.Parse(start.discovery.AuthorizationEndpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: an authorization endpoint that is no URL", ErrPlanDiscovery)
	}
	query := authorization.Query()
	query.Set("response_type", connectResponseTypeCode)
	query.Set("client_id", definition.SignIn.ClientId)
	if flow.knownClientId != "" {
		query.Set("client_id", flow.knownClientId)
	} else {
		query.Set(planAuthorizeNameHintName, definition.SignIn.NameHint)
	}
	query.Set(planAuthorizeHostIdName, planHostIdUrn(flow.hostId))
	query.Set(planResourceName, definition.SignIn.Resource)
	if hint != "" {
		query.Set("login_hint", hint)
	}
	query.Set("redirect_uri", flow.redirect.String())
	query.Set("scope", strings.Join(definition.SignIn.Scopes, " "))
	query.Set("state", flow.request.state)
	query.Set("nonce", flow.request.nonce)
	query.Set("code_challenge", flow.request.challenge)
	query.Set("code_challenge_method", connectChallengeMethodS256)
	authorization.RawQuery = query.Encode()
	flow.authorize = authorization.String()
	ok = true
	return flow, nil
}

// The URL the person's browser opens: the company's sign-in and consent.
func (self *PlanSigninBrowser) AuthorizationUrl() string {
	return self.authorize
}

// The redirect the company sends the browser to: the loopback's.
func (self *PlanSigninBrowser) RedirectUri() string {
	return self.redirect.String()
}

// The loopback the redirect lands on.
func (self *PlanSigninBrowser) Loopback() *ConnectLoopback {
	return self.loopback
}

// The request's challenge, state and nonce, for the host and for tests; its verifier never leaves the flow.
func (self *PlanSigninBrowser) Request() *ConnectRequest {
	return &ConnectRequest{challenge: self.request.challenge, state: self.request.state, nonce: self.request.nonce, expiresAt: self.request.expiresAt}
}

// Ends the flow: its loopback, its request's verifier and any sign-in held for a confirmation. Safe to call again.
func (self *PlanSigninBrowser) Close() {
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return true
		}
		self.closed, self.done = true, true
		if self.request != nil {
			self.request.clear()
		}
		return false
	}()
	if closed {
		return
	}
	close(self.ended)
	if self.loopback != nil {
		self.loopback.Close()
	}
	self.core.drop()
}

// Waits for the loopback's one request and completes the sign-in with it; refused once the request's life has passed,
// or once the flow was closed.
func (self *PlanSigninBrowser) Wait(ctx context.Context) (*PlanSigninResult, error) {
	clock := self.core.signin.clock
	remaining := self.request.expiresAt.Sub(clock.Now())
	if remaining <= 0 {
		self.Close()
		return nil, ErrPlanSigninExpired
	}
	wait := &HarnessWait{Row: "K-87", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: "your plan sign-in in the browser",
		Deadline: self.request.expiresAt}
	// the person's time ends at the request's own life, and is none of the work a daemon and its caller bound (§5.8)
	resume := pauseRequest(ctx)
	redirect, err := waitForWork(ctx, clock, wait, func(ctx context.Context) (*url.URL, error) {
		select {
		case redirect := <-self.loopback.Taken():
			return redirect, nil
		case <-self.ended:
			return nil, ErrPlanSigninSpent
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	resume()
	switch {
	case err == nil:
		return self.Complete(ctx, redirect.String())
	case errors.Is(err, ErrPlanSigninSpent):
		return nil, ErrPlanSigninSpent
	case errors.Is(err, ErrHarnessWaitDeadline):
		self.Close()
		return nil, ErrPlanSigninExpired
	}
	self.Close()
	return nil, err
}

// Completes the sign-in with the redirect the company sent the browser to (see the file header's redirect row onward):
// the flow's one redirect, whatever it holds. A *PlanSecondAccountError holds the sign-in for ConfirmReplace, the flow
// open until then; every other outcome ends it.
func (self *PlanSigninBrowser) Complete(ctx context.Context, redirectUrl string) (*PlanSigninResult, error) {
	spent := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.done {
			return true
		}
		self.done = true
		return false
	}()
	if spent {
		return nil, ErrPlanSigninSpent
	}
	held := false
	defer func() {
		if !held {
			self.Close()
		}
	}()
	if !self.core.signin.clock.Now().Before(self.request.expiresAt) {
		return nil, ErrPlanSigninExpired
	}
	code, clientId, err := self.checkRedirect(redirectUrl)
	if err != nil {
		return nil, err
	}
	testHookSecret(connectCodeSecretKind, []byte(code))
	start := self.core.start
	signin := self.core.signin
	form := url.Values{}
	form.Set("grant_type", connectGrantAuthorizationCode)
	form.Set("code", code)
	form.Set("redirect_uri", self.redirect.String())
	form.Set("client_id", clientId)
	form.Set(planResourceName, start.definition.SignIn.Resource)
	if err := self.core.check(ctx); err != nil {
		return nil, err
	}
	verifier := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return ""
		}
		return string(self.request.verifier)
	}()
	if verifier == "" {
		return nil, ErrPlanSigninSpent
	}
	form.Set("code_verifier", verifier)
	answer, err := connectTokenPost(ctx, start.doer, start.discovery.TokenEndpoint, form, start.definition.SignIn.Scopes, signin.oauth(), signin.clock)
	if err != nil {
		err = planSigninTokenError(start.definition, err)
		if errors.Is(err, ErrPlanCompanyRefused) {
			// the company may have dropped the client it issued: the next sign-in asks for a new one
			signin.store.forgetClient(start.definition.Id, clientId)
		}
		return nil, err
	}
	identity, err := self.core.identity(ctx, answer, clientId, self.request.nonce)
	if err != nil {
		answer.clear()
		return nil, err
	}
	result, kept, err := self.core.keep(ctx, &planSigninAnswer{answer: answer, identity: identity, clientId: clientId, hostId: self.hostId})
	if kept {
		held = true
		return nil, err
	}
	answer.clear()
	return result, err
}

// The person confirmed replacing the standing login of another account that Complete named: see plan_signin.go. The
// flow ends unless the standing login could not be ended.
func (self *PlanSigninBrowser) ConfirmReplace(ctx context.Context, origin SidecarActOrigin) (*PlanSigninResult, error) {
	result, err := self.core.confirmReplace(ctx, origin)
	if err == nil {
		self.Close()
	}
	return result, err
}

// The code the redirect carries and the client it was issued to, once it holds to the flow (see the file header's
// redirect row).
func (self *PlanSigninBrowser) checkRedirect(redirectUrl string) (string, string, error) {
	received, err := url.Parse(redirectUrl)
	if err != nil {
		return "", "", fmt.Errorf("%w: a redirect that is no URL", ErrPlanSigninRedirect)
	}
	if !strings.EqualFold(received.Scheme, self.redirect.Scheme) || !strings.EqualFold(received.Host, self.redirect.Host) ||
		received.EscapedPath() != self.redirect.EscapedPath() || received.OmitHost != self.redirect.OmitHost || received.Opaque != "" || received.User != nil || received.Fragment != "" {
		return "", "", fmt.Errorf("%w: a redirect that does not name this sign-in", ErrPlanSigninRedirect)
	}
	query, err := url.ParseQuery(received.RawQuery)
	if err != nil {
		return "", "", fmt.Errorf("%w: a redirect whose query does not read", ErrPlanSigninRedirect)
	}
	if len(query["state"]) != 1 || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(self.request.state)) != 1 {
		return "", "", fmt.Errorf("%w: a state that is not the sign-in's", ErrPlanSigninRedirect)
	}
	issuer := self.core.start.discovery.Issuer
	switch issValues := query["iss"]; {
	case 1 < len(issValues):
		return "", "", fmt.Errorf("%w: more than one iss", ErrPlanSigninRedirect)
	case len(issValues) == 1 && issValues[0] != issuer:
		return "", "", fmt.Errorf("%w: an iss that is not the issuer's (RFC 9207)", ErrPlanSigninRedirect)
	case len(issValues) == 0 && self.core.start.discovery.IssParameterSupported:
		return "", "", fmt.Errorf("%w: no iss from an issuer that sends one (RFC 9207)", ErrPlanSigninRedirect)
	}
	if query.Has("error") {
		// its code, never its description, which the company's page wrote
		code := query.Get("error")
		switch {
		case code == "access_denied":
			return "", "", ErrPlanSigninDenied
		case planErrorCode(code, planClientRefusedCodes):
			self.core.signin.store.forgetClient(self.core.start.definition.Id, self.knownClientId)
			return "", "", ErrPlanCompanyRefused
		case planErrorCode(code, self.core.start.definition.Errors.NotAllowed):
			return "", "", planRefusal(PlanCodeNotAllowed, self.core.start.definition.Id, ErrPlanNotEligible, "the company does not let the account's plan in")
		}
		return "", "", fmt.Errorf("%w: %s", ErrPlanSigninFailed, planRefusalWord(code))
	}
	code := query.Get("code")
	if code == "" || len(query["code"]) != 1 {
		return "", "", fmt.Errorf("%w: a redirect that carries no code", ErrPlanSigninRedirect)
	}
	clientId := self.knownClientId
	switch issued := query["client_id"]; {
	case 1 < len(issued):
		return "", "", fmt.Errorf("%w: more than one client", ErrPlanSigninRedirect)
	case len(issued) == 1 && clientId != "" && issued[0] != clientId:
		return "", "", fmt.Errorf("%w: another client than this app's", ErrPlanSigninRedirect)
	case len(issued) == 1:
		clientId = issued[0]
	}
	if !serviceClientPattern.MatchString(clientId) || clientId == self.core.start.definition.SignIn.ClientId {
		return "", "", fmt.Errorf("%w: a first sign-in that names no client of this app's", ErrPlanSigninRedirect)
	}
	return code, clientId, nil
}

// OAuth's words for a client the company does not take (RFC 6749 sections 4.1.2.1 and 5.2).
var planClientRefusedCodes = []string{"invalid_client", "unauthorized_client"}

// A token request's error as a sign-in reports it: a client the company does not take as ErrPlanCompanyRefused, the
// plan's not_allowed and a 403 as plan_not_allowed, another refusal by its code alone, a lost answer as plan_unreachable.
func planSigninTokenError(definition *PlanDefinition, err error) error {
	var refusal *connectTokenRefusal
	switch {
	case errors.As(err, &refusal):
		switch {
		case planErrorCode(refusal.code, planClientRefusedCodes):
			return ErrPlanCompanyRefused
		case refusal.status == http.StatusForbidden || planErrorCode(refusal.code, definition.Errors.NotAllowed):
			return planRefusal(PlanCodeNotAllowed, definition.Id, ErrPlanNotEligible, "the company does not let the account's plan in")
		}
		return fmt.Errorf("%w: %s", ErrPlanSigninFailed, planRefusalWord(refusal.code))
	case errors.Is(err, errConnectTokenLost):
		return planRefusal(PlanCodeUnreachable, definition.Id, err, "the company's answer to the sign-in did not arrive")
	}
	return err
}

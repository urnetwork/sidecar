//go:build !ios_extension && !sidecar_http

// Signing in to ChatGPT (DESIGN-COMPUTE §30.5's steps 1, 2, 4 and 5; R-PLAN-1, D-PLAN-1; PLAN-M12-05; QD-1772, QD-1777):
// the app registers for this person at first use, then the person signs in on the company's page in their own browser,
// and the redirect lands on the device. The checks every sign-in makes first are plan_signin.go's.
//
//	platform   a computer takes the loopback (oauth_loopback.go: 127.0.0.1 on a random port, never a URnetwork host); a
//	           phone takes the app's private-use scheme (RFC 8252 section 7.1), which lands in the app alone; ur.io's page
//	           starts no ChatGPT sign-in (QD-1777: it uses a login made in an app or with ur), so the js legs refuse it
//	register   a POST to the company's registration endpoint, from its metadata, of the plans line's client id (the
//	           company's dynamic one), this device's host id, the redirect and the name hint: the answer is the client the
//	           company made for this person, the same at each sign-in of theirs, which the login keeps
//	request    in memory: a PKCE verifier and its S256 challenge, a state and a nonce, each used once, kept at most the
//	           flow's life (ConnectRequest); the scopes the plans line names, which must ask for an ID token
//	redirect   its scheme, host and path the flow's own; state the flow's, compared in constant time, then spent, the flow
//	           ending at its first redirect whatever it holds; RFC 9207's iss the issuer where present, and required where
//	           the company's metadata says it sends one; an error ends the flow with its code alone, never the company's
//	           description, which its page wrote (TestPlanErrorDescriptionNeverShown)
//	exchange   the code, the verifier and the redirect at the token endpoint, from the device, by the plan's exit; the ID
//	           token's iss, aud, nonce and sub checked (oauth_idtoken.go), then the login kept (plan_signin.go)
//
// Safe for concurrent use. The flow's state and any held answer are
// guarded separately. No state lock spans a network call.

package sidecar

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The registration request's names (the fixture's until the owner's check, QD-1772) and OIDC's scope that asks for an
// ID token: identifiers.
const (
	planRegisterClientIdName = "client_id"
	planRegisterHostIdName   = "ext_agent_host_id"
	planRegisterRedirectName = "redirect_uri"
	planRegisterNameHintName = "client_name"
	planOpenIdScope          = "openid"
)

// A private-use URI scheme (RFC 8252 section 7.1, RFC 3986 section 3.1) with a dot, as reverse domain names are.
var planAppSchemePattern = regexp.MustCompile(`^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+$`)

// One ChatGPT sign-in: see the file header.
type PlanSigninBrowser struct {
	core      planSigninCore
	request   *ConnectRequest
	redirect  *url.URL
	loopback  *ConnectLoopback
	authorize string
	clientId  string
	hostId    string
	// closed by Close, which ends a Wait
	ended chan struct{}

	stateLock sync.Mutex
	done      bool
	closed    bool
}

// Begins the person's ChatGPT sign-in, refusing before any network what plan_signin.go's rows refuse, then registering
// this device's client for the person: the caller opens AuthorizationUrl in the system browser, then calls Wait (the
// loopback's) or Complete (the app's callback), and Close in every case.
func (self *PlanSignin) BeginBrowser(ctx context.Context, args *PlanSigninArgs) (*PlanSigninBrowser, error) {
	return self.beginBrowser(ctx, args, nil)
}

// BeginBrowser, for a Replace's target where one is named.
func (self *PlanSignin) beginBrowser(ctx context.Context, args *PlanSigninArgs, replace *planReplaceTarget) (*PlanSigninBrowser, error) {
	if args != nil && modelEgressInPage {
		// ur.io uses a ChatGPT login made in an app or with ur (QD-1777)
		return nil, fmt.Errorf("%w: ur.io starts no ChatGPT sign-in: sign in in an app or with ur", ErrPlanSigninPlatform)
	}
	start, err := self.start(ctx, args, PlanSignInBrowser, replace)
	if err != nil {
		return nil, err
	}
	definition := start.definition
	if start.discovery.AuthorizationEndpoint == "" || start.discovery.RegistrationEndpoint == "" || start.discovery.RevocationEndpoint == "" {
		return nil, fmt.Errorf("%w: missing authorization, registration or revocation endpoint", ErrPlanDiscovery)
	}
	if !slices.Contains(definition.SignIn.Scopes, planOpenIdScope) {
		return nil, fmt.Errorf("%w: the plans line asks for no ID token, so the sign-in could name no account", ErrConnectionInvalid)
	}
	flow := &PlanSigninBrowser{core: planSigninCore{signin: self, start: start}, ended: make(chan struct{})}
	ok := false
	defer func() {
		if !ok {
			flow.Close()
		}
	}()
	switch start.me.Platform {
	case DeviceSealPlatformDesktop:
		if args.AppScheme != "" {
			return nil, fmt.Errorf("%w: a computer's sign-in returns through its loopback", ErrPlanSigninPlatform)
		}
		loopback, err := NewConnectLoopback(definition.Id, self.oauth())
		if err != nil {
			return nil, err
		}
		flow.loopback = loopback
		flow.redirect, _ = url.Parse(loopback.RedirectUri())
	case DeviceSealPlatformIos, DeviceSealPlatformAndroid:
		if !planAppSchemePattern.MatchString(args.AppScheme) {
			return nil, fmt.Errorf("%w: a phone's sign-in returns through the app's private-use scheme", ErrPlanSigninPlatform)
		}
		// scheme:/cb/<plan>, with no authority, so it names no host (RFC 8252 section 7.1)
		flow.redirect = &url.URL{Scheme: args.AppScheme, Path: "/cb/" + definition.Id, OmitHost: true}
	default:
		return nil, fmt.Errorf("%w: a platform this build does not sign in on", ErrPlanSigninPlatform)
	}
	if flow.hostId, err = self.hostId(); err != nil {
		return nil, err
	}
	if flow.clientId, err = flow.register(ctx); err != nil {
		return nil, err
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
	query.Set("client_id", flow.clientId)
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

// The registration's answer this build reads.
type planRegistration struct {
	ClientId string `json:"client_id"`
}

// Registers this device's client for the person (see the file header's register row): the client the company made.
func (self *PlanSigninBrowser) register(ctx context.Context) (string, error) {
	start := self.core.start
	signin := self.core.signin
	form := url.Values{}
	form.Set(planRegisterClientIdName, start.definition.SignIn.ClientId)
	form.Set(planRegisterHostIdName, self.hostId)
	form.Set(planRegisterRedirectName, self.redirect.String())
	form.Set(planRegisterNameHintName, start.definition.SignIn.NameHint)
	body, status, err := planPostForm(ctx, start.doer, start.discovery.RegistrationEndpoint, form, signin.settings, signin.oauth(), signin.clock)
	if err != nil {
		return "", planRefusal(PlanCodeUnreachable, start.definition.Id, err, "the company's registration did not answer")
	}
	registration := &planRegistration{}
	if status != http.StatusOK && status != http.StatusCreated {
		code := struct {
			Error string `json:"error"`
		}{}
		if json.Unmarshal(body, &code) == nil && code.Error != "" {
			return "", fmt.Errorf("%w: registration %s", ErrPlanSigninFailed, planRefusalWord(code.Error))
		}
		return "", planRefusal(PlanCodeUnreachable, start.definition.Id, nil, "the company's registration answered %d", status)
	}
	if err := json.Unmarshal(body, registration); err != nil || !serviceClientPattern.MatchString(registration.ClientId) {
		return "", fmt.Errorf("%w: a registration that names no client", ErrPlanSigninFailed)
	}
	return registration.ClientId, nil
}

// The URL the person's browser opens: the company's sign-in and consent.
func (self *PlanSigninBrowser) AuthorizationUrl() string {
	return self.authorize
}

// The redirect the company sends the browser to: the loopback's, or the app's.
func (self *PlanSigninBrowser) RedirectUri() string {
	return self.redirect.String()
}

// The loopback, nil where the app captures the redirect.
func (self *PlanSigninBrowser) Loopback() *ConnectLoopback {
	return self.loopback
}

// The client the company made for this person.
func (self *PlanSigninBrowser) ClientId() string {
	return self.clientId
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
// or once the flow was closed. A flow the app completes has no loopback to wait on.
func (self *PlanSigninBrowser) Wait(ctx context.Context) (*PlanSigninResult, error) {
	if self.loopback == nil {
		return nil, fmt.Errorf("%w: this sign-in's redirect is the app's to hand to Complete", ErrPlanSigninRedirect)
	}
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
	code, err := self.checkRedirect(redirectUrl)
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
	form.Set("client_id", self.clientId)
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
		return nil, planSigninTokenError(start.definition, err)
	}
	identity, err := self.core.identity(answer, self.clientId, self.request.nonce)
	if err != nil {
		answer.clear()
		return nil, err
	}
	result, kept, err := self.core.keep(ctx, &planSigninAnswer{answer: answer, identity: identity, clientId: self.clientId, hostId: self.hostId})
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

// The code the redirect carries, once it holds to the flow (see the file header's redirect row).
func (self *PlanSigninBrowser) checkRedirect(redirectUrl string) (string, error) {
	received, err := url.Parse(redirectUrl)
	if err != nil {
		return "", fmt.Errorf("%w: a redirect that is no URL", ErrPlanSigninRedirect)
	}
	if !strings.EqualFold(received.Scheme, self.redirect.Scheme) || !strings.EqualFold(received.Host, self.redirect.Host) ||
		received.EscapedPath() != self.redirect.EscapedPath() || received.OmitHost != self.redirect.OmitHost || received.Opaque != "" || received.User != nil || received.Fragment != "" {
		return "", fmt.Errorf("%w: a redirect that does not name this sign-in", ErrPlanSigninRedirect)
	}
	query, err := url.ParseQuery(received.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: a redirect whose query does not read", ErrPlanSigninRedirect)
	}
	if len(query["state"]) != 1 || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(self.request.state)) != 1 {
		return "", fmt.Errorf("%w: a state that is not the sign-in's", ErrPlanSigninRedirect)
	}
	issuer := self.core.start.discovery.Issuer
	switch issValues := query["iss"]; {
	case 1 < len(issValues):
		return "", fmt.Errorf("%w: more than one iss", ErrPlanSigninRedirect)
	case len(issValues) == 1 && issValues[0] != issuer:
		return "", fmt.Errorf("%w: an iss that is not the issuer's (RFC 9207)", ErrPlanSigninRedirect)
	case len(issValues) == 0 && self.core.start.discovery.IssParameterSupported:
		return "", fmt.Errorf("%w: no iss from an issuer that sends one (RFC 9207)", ErrPlanSigninRedirect)
	}
	if query.Has("error") {
		// its code, never its description, which the company's page wrote
		if query.Get("error") == "access_denied" {
			return "", ErrPlanSigninDenied
		}
		return "", fmt.Errorf("%w: %s", ErrPlanSigninFailed, planRefusalWord(query.Get("error")))
	}
	code := query.Get("code")
	if code == "" || len(query["code"]) != 1 {
		return "", fmt.Errorf("%w: a redirect that carries no code", ErrPlanSigninRedirect)
	}
	return code, nil
}

// A token request's error as a sign-in reports it: the plan's not_allowed and a 403 as plan_not_allowed, another refusal
// by its code alone, a lost answer as plan_unreachable.
func planSigninTokenError(definition *PlanDefinition, err error) error {
	var refusal *connectTokenRefusal
	switch {
	case errors.As(err, &refusal):
		if refusal.status == http.StatusForbidden || planErrorCode(refusal.code, definition.Errors.NotAllowed) {
			return planRefusal(PlanCodeNotAllowed, definition.Id, err, "the company does not let the account's plan in")
		}
		return fmt.Errorf("%w: %s", ErrPlanSigninFailed, planRefusalWord(refusal.code))
	case errors.Is(err, errConnectTokenLost):
		return planRefusal(PlanCodeUnreachable, definition.Id, err, "the company's answer to the sign-in did not arrive")
	}
	return err
}

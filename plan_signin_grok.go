//go:build !ios_extension && !sidecar_http

// Signing in to Grok (DESIGN-COMPUTE §30.5's step 3; R-PLAN-1, D-PLAN-1; PLAN-M12-06; Q-PLAN-4 as QD-1771 keeps it, QD-1772):
// the notice first, then the disclosure, then a short code the person types at xAI (RFC 8628's device authorization
// grant). The checks every sign-in makes first are plan_signin.go's.
//
//	notice     before anything leaves the device, the screen shows PlanGrokNotice, the design's words: xAI's page names
//	           Grok Build, not URnetwork, and xAI may block this or suspend the person's Grok account. A sign-in asked
//	           without NoticeAccepted answers PlanNoticeRequiredError and sends nothing (TestGrokNoticeBeforeAnyRequest)
//	referrer   every request, the metadata's among them, names the plans line's referrer, so xAI sees that it comes from
//	           URnetwork (TestGrokEachRequestNamesUrnetwork)
//	client     the client id and the scopes are the plans line's (QD-1771: xAI's public client, as published apps use
//	           it), so a policy can swap in URnetwork's own the day xAI gives one, and no release carries one
//	code       the device shows the short code and xAI's address, which must be on the plan's signed hosts; the person
//	           opens it in any browser, on any device, so a machine with no browser signs in too (TestGrokHeadless)
//	pace       the device asks at the pace xAI's answer names (DeviceCodeIntervalDefault where it names none), each
//	           slow_down adding DeviceCodeSlowDownStep for that ask and every later one (RFC 8628 section 3.5), for at most
//	           the code's life and DeviceCodeWaitMax; a code that lapses, or a person who declines, ends the sign-in with
//	           nothing kept
//	answer     the ID token's iss, aud and sub checked, with no nonce (a device code carries none), then the login kept
//	           (plan_signin.go); a 403, or the plans line's not_allowed code, is plan_not_allowed: the tier is not let in,
//	           and signing in again does not help
//
// Safe for concurrent use. The flow's state and any held answer are
// guarded separately. No state lock spans a network call.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// RFC 8628's grant type and its errors (sections 3.4 and 3.5): identifiers.
const (
	planDeviceCodeGrant        = "urn:ietf:params:oauth:grant-type:device_code"
	planDeviceCodePending      = "authorization_pending"
	planDeviceCodeSlowDown     = "slow_down"
	planDeviceCodeExpired      = "expired_token"
	planDeviceCodeAccessDenied = "access_denied"
)

// One Grok sign-in: see the file header.
type PlanSigninDeviceCode struct {
	core       planSigninCore
	deviceCode string
	userCode   string
	verify     string
	complete   string
	interval   time.Duration
	deadline   time.Time
	hostId     string
	// closed by Close, which ends a Wait
	ended chan struct{}

	stateLock sync.Mutex
	done      bool
	closed    bool
}

// The device authorization endpoint's answer (RFC 8628 section 3.2).
type planDeviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationUri         string `json:"verification_uri"`
	VerificationUriComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
}

// Begins the person's Grok sign-in, refusing before any network what plan_signin.go's rows refuse, the notice among
// them, then asking xAI for a code: the caller shows UserCode and VerificationUri, then calls Wait, and Close in every
// case.
func (self *PlanSignin) BeginDeviceCode(ctx context.Context, args *PlanSigninArgs) (*PlanSigninDeviceCode, error) {
	return self.beginDeviceCode(ctx, args, nil)
}

// BeginDeviceCode, for a Replace's target where one is named.
func (self *PlanSignin) beginDeviceCode(ctx context.Context, args *PlanSigninArgs, replace *planReplaceTarget) (*PlanSigninDeviceCode, error) {
	start, err := self.start(ctx, args, PlanSignInDeviceCode, replace)
	if err != nil {
		return nil, err
	}
	definition := start.definition
	if start.discovery.DeviceAuthorizationEndpoint == "" {
		return nil, fmt.Errorf("%w: no device authorization endpoint", ErrPlanDiscovery)
	}
	hostId, err := self.hostId()
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("client_id", definition.SignIn.ClientId)
	form.Set("scope", strings.Join(definition.SignIn.Scopes, " "))
	body, status, err := planPostForm(ctx, start.doer, start.discovery.DeviceAuthorizationEndpoint, form, self.settings, self.oauth(), self.clock)
	if err != nil {
		return nil, planRefusal(PlanCodeUnreachable, definition.Id, err, "the company's device code did not arrive")
	}
	if status != http.StatusOK {
		code := struct {
			Error string `json:"error"`
		}{}
		if json.Unmarshal(body, &code) == nil && code.Error != "" {
			if status == http.StatusForbidden || planErrorCode(code.Error, definition.Errors.NotAllowed) {
				return nil, planRefusal(PlanCodeNotAllowed, definition.Id, nil, "the company does not let the account's plan in")
			}
			return nil, fmt.Errorf("%w: %s", ErrPlanSigninFailed, planRefusalWord(code.Error))
		}
		return nil, planRefusal(PlanCodeUnreachable, definition.Id, nil, "the company's device code answered %d", status)
	}
	authorization := &planDeviceAuthorization{}
	if err := json.Unmarshal(body, authorization); err != nil || authorization.DeviceCode == "" || authorization.UserCode == "" ||
		authorization.ExpiresIn <= 0 || !connectionTextValid(authorization.UserCode, self.oauth().DefinitionStringMaxByteCount) {
		return nil, fmt.Errorf("%w: a device code answer that does not read", ErrPlanSigninFailed)
	}
	// the address the person is sent to is the plan's: a token's company, never another's page
	if !definition.AllowsUrl(authorization.VerificationUri) ||
		(authorization.VerificationUriComplete != "" && !definition.AllowsUrl(authorization.VerificationUriComplete)) {
		return nil, fmt.Errorf("%w: a verification address off the plan's signed hosts", ErrPlanDiscovery)
	}
	testHookSecret(connectCodeSecretKind, []byte(authorization.DeviceCode))
	interval := time.Duration(min(authorization.Interval, int64(self.settings.DeviceCodeWaitMax/time.Second))) * time.Second
	if authorization.Interval <= 0 {
		interval = self.settings.DeviceCodeIntervalDefault
	}
	now := self.clock.Now()
	life := time.Duration(min(authorization.ExpiresIn, int64(self.settings.DeviceCodeWaitMax/time.Second))) * time.Second
	return &PlanSigninDeviceCode{
		core:       planSigninCore{signin: self, start: start},
		deviceCode: authorization.DeviceCode,
		userCode:   authorization.UserCode,
		verify:     authorization.VerificationUri,
		complete:   authorization.VerificationUriComplete,
		interval:   interval,
		deadline:   now.Add(life),
		hostId:     hostId,
		ended:      make(chan struct{}),
	}, nil
}

// The short code the person types at the company.
func (self *PlanSigninDeviceCode) UserCode() string {
	return self.userCode
}

// The company's address where the person types the code, on the plan's signed hosts.
func (self *PlanSigninDeviceCode) VerificationUri() string {
	return self.verify
}

// The address with the code in it, where the company gives one; empty otherwise.
func (self *PlanSigninDeviceCode) VerificationUriComplete() string {
	return self.complete
}

// When the sign-in stops waiting.
func (self *PlanSigninDeviceCode) Deadline() time.Time {
	return self.deadline
}

// Ends the flow and any sign-in held for a confirmation. Safe to call again.
func (self *PlanSigninDeviceCode) Close() {
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return true
		}
		self.closed, self.done = true, true
		return false
	}()
	if closed {
		return
	}
	close(self.ended)
	self.core.drop()
}

// Asks the company at its pace until the person answers (see the file header's pace and answer rows). A
// *PlanSecondAccountError holds the sign-in for ConfirmReplace, the flow open until then; every other outcome ends it.
func (self *PlanSigninDeviceCode) Wait(ctx context.Context) (*PlanSigninResult, error) {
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
	start := self.core.start
	signin := self.core.signin
	definition := start.definition
	interval := self.interval
	// until the person decides, the polls and their paces are the person's time, which ends at the code's own deadline and
	// is none of the work a daemon and its caller bound (§5.8)
	resume := pauseRequest(ctx)
	defer resume()
	for {
		remaining := self.deadline.Sub(signin.clock.Now())
		if remaining <= 0 {
			return nil, ErrPlanSigninLapsed
		}
		// one poll's pace of the wait for the person, whose code lapses at self.deadline
		wait := &HarnessWait{Row: "K-87", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: "your plan sign-in with the code",
			Deadline: signin.clock.Now().Add(min(interval, remaining))}
		over := false
		if err := WaitRegistered(ctx, signin.clock, wait, self.ended, func() error { over = true; return nil }); err != nil {
			return nil, err
		}
		if !over {
			return nil, ErrPlanSigninSpent
		}
		if !signin.clock.Now().Before(self.deadline) {
			return nil, ErrPlanSigninLapsed
		}
		form := url.Values{}
		if err := self.core.check(ctx); err != nil {
			return nil, err
		}
		form.Set("grant_type", planDeviceCodeGrant)
		form.Set("device_code", self.deviceCode)
		form.Set("client_id", definition.SignIn.ClientId)
		answer, err := connectTokenPost(ctx, start.doer, start.discovery.TokenEndpoint, form, definition.SignIn.Scopes, signin.oauth(), signin.clock)
		var refusal *connectTokenRefusal
		if errors.As(err, &refusal) && refusal.status != http.StatusForbidden {
			switch refusal.code {
			case planDeviceCodePending:
				continue
			case planDeviceCodeSlowDown:
				interval += signin.settings.DeviceCodeSlowDownStep
				continue
			case planDeviceCodeExpired:
				return nil, ErrPlanSigninLapsed
			case planDeviceCodeAccessDenied:
				return nil, ErrPlanSigninDenied
			}
		}
		if err != nil {
			return nil, planSigninTokenError(definition, err)
		}
		if !signin.clock.Now().Before(self.deadline) {
			answer.clear()
			return nil, ErrPlanSigninLapsed
		}
		resume()
		identity, err := self.core.identity(answer, definition.SignIn.ClientId, "")
		if err != nil {
			answer.clear()
			return nil, err
		}
		result, kept, err := self.core.keep(ctx, &planSigninAnswer{answer: answer, identity: identity, clientId: definition.SignIn.ClientId, hostId: self.hostId})
		if kept {
			held = true
			return nil, err
		}
		answer.clear()
		return result, err
	}
}

// The person confirmed replacing the standing login of another account that Wait named: see plan_signin.go. The flow
// ends unless the standing login could not be ended.
func (self *PlanSigninDeviceCode) ConfirmReplace(ctx context.Context, origin SidecarActOrigin) (*PlanSigninResult, error) {
	result, err := self.core.confirmReplace(ctx, origin)
	if err == nil {
		self.Close()
	}
	return result, err
}

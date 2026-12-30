//go:build !ios_extension && !sidecar_http

// The account, limit and sign-in projections shared by the desktop control
// methods, ur and the apps. A projection never opens a sealed credential.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// The plan stands in no login on this device.
const PlanStateNone ConnectionState = "none"

// Why a plan's login is off (PlanView.Reason): the company lets the account's plan in no other app, or takes no sign-in
// from this one.
const (
	PlanReasonNotEligible    = ConnectionReasonNotAllowed
	PlanReasonCompanyRefused = ConnectionReasonClientRefused
)

// Where the person sees and manages what they used of their ChatGPT plan, OpenAI's own page.
const planChatGptUsageUrl = "https://chatgpt.com/settings/usage"

// The company's page on the plan's usage, "" where this build knows none.
func PlanUsageUrl(planId string) string {
	if planId == PlanIdChatGpt {
		return planChatGptUsageUrl
	}
	return ""
}

// One plan on this device: its login, or that there is none. It carries no provider identifier or raw reply.
type PlanView struct {
	Id string `json:"id"`
	// The account signed in here; "" for none.
	Account string `json:"account"`
	// While none is signed in, the account that was here last; "" for none.
	KnownAccount string `json:"known_account,omitempty"`
	// PlanStateNone, or the login's. Off with no reason is a plan the newest policy no longer lists.
	State  ConnectionState  `json:"state"`
	Reason ConnectionReason `json:"reason,omitempty"`
	Limit  *PlanLimit       `json:"limit,omitempty"`
	// The person's standing answer at a limit, and that runs nobody started may use the plan.
	WaitAtLimit bool        `json:"wait_at_limit"`
	Background  bool        `json:"background"`
	UsageUrl    string      `json:"usage_url,omitempty"`
	Exit        ModelEgress `json:"exit"`
	// The other programs on this computer that may use it through the gateway.
	Harnesses []string `json:"harnesses"`
}

// The desktop registers its own grant reader. Hosts without a gateway have no local switch.
var planLocalHarnesses func(*Sidecar) (map[string][]string, error)

// The plans the newest policy lists on, in its order, each with this device's login or none, then a login of a plan it
// no longer lists.
func (self *Sidecar) PlanViews(ctx context.Context) ([]*PlanView, error) {
	store, err := self.PlanStore()
	if err != nil {
		return nil, err
	}
	_, memberId, err := store.member(false)
	if err != nil {
		return nil, err
	}
	entries, err := store.list(ctx, memberId)
	if err != nil {
		return nil, err
	}
	var grants map[string][]string
	if len(entries) > 0 && planLocalHarnesses != nil {
		grants, err = planLocalHarnesses(self)
		if err != nil {
			return nil, err
		}
	}
	return store.views(entries, grants)
}

// See PlanViews.
func (self *PlanStore) views(entries []*ConnectionEntry, grants map[string][]string) ([]*PlanView, error) {
	var definitions *PlanDefinitions
	if self.definitions != nil {
		// with no policy to read, no plan is offered, and a login here is still shown so that it can be ended
		definitions, _ = self.definitions.PlanDefinitions()
	}
	now := self.connections.clock.Now().UnixMilli()
	views := []*PlanView{}
	for _, id := range []string{PlanIdChatGpt, PlanIdGrok} {
		listed := definitions.Get(id) != nil
		entry := planLoginOf(entries, id)
		if entry == nil {
			if !listed {
				continue
			}
			view := &PlanView{Id: id, State: PlanStateNone, UsageUrl: PlanUsageUrl(id), Exit: ModelEgressDevice, Harnesses: []string{}}
			if accounts, err := self.known.accounts(id); err == nil && len(accounts) != 0 {
				view.KnownAccount = accounts[0].Name
			}
			views = append(views, view)
			continue
		}
		view := planViewOf(entry.Connection, now, grants)
		if !listed {
			view.State, view.Reason, view.Limit = ConnectionStateOff, "", nil
		}
		views = append(views, view)
	}
	return views, nil
}

// Projects a login only through named fields. A limit whose time has come is over until the company says otherwise.
func planViewOf(connection *Connection, now int64, grants map[string][]string) *PlanView {
	login := connection.Plan
	view := &PlanView{Id: login.Id, State: connection.State, Reason: connection.Reason, Exit: login.Egress, WaitAtLimit: login.WaitAtLimit,
		Background: login.Background, UsageUrl: PlanUsageUrl(login.Id), Harnesses: append([]string{}, grants[login.Id]...)}
	if connection.Account != nil {
		view.Account = connection.Account.Name
	}
	if connection.State == ConnectionStateLimited {
		if now < login.LimitedUntilMs {
			view.Limit = login.limit()
		} else {
			view.State = ConnectionStateActive
		}
	}
	return view
}

// A transient presentation for a browser or a user code. No verifier,
// device code, redirect response or provider token crosses the control call.
type PlanPresentation struct {
	Standing     string `json:"standing,omitempty"`
	New          string `json:"new,omitempty"`
	Confirmation string `json:"confirmation,omitempty"`
	Id           string `json:"id"`
	Url          string `json:"url"`
	RedirectUri  string `json:"redirect_uri,omitempty"`
	UserCode     string `json:"user_code,omitempty"`
	ExpiresAtMs  int64  `json:"expires_at_ms"`
}

// The company's page returns to this device's loopback, on a phone too, and a
// device code stays with its poller: what it answers counts for a second
// account's confirmation alone.
type PlanPresenter func(*PlanPresentation) (string, error)

// Start a sign-in. The presenter never owns a flow. In particular, returning
// an error immediately closes it. ErrPlanNotRevoked comes with a login that is
// kept: it took the place of another account's, which its company was not told of.
func (self *Sidecar) PresentPlanSignin(ctx context.Context, args *PlanSigninArgs, present PlanPresenter) error {
	if args == nil || args.Origin != SidecarActConfirmed || !planLoginIdKnown(args.PlanId) || present == nil {
		return ErrPlanSigninRefused
	}
	if args.PlanId == PlanIdGrok && !args.NoticeAccepted {
		return &PlanNoticeRequiredError{PlanId: args.PlanId, Text: PlanGrokNotice}
	}
	signin, err := self.PlanSignin()
	if err != nil {
		return err
	}
	request := *args
	request.Egress, err = self.modelPlanChoice(ctx, request.PlanId)
	if err != nil {
		return err
	}
	var browser *PlanSigninBrowser
	var code *PlanSigninDeviceCode
	if request.PlanId == PlanIdChatGpt {
		browser, err = signin.BeginBrowser(ctx, &request)
	} else {
		code, err = signin.BeginDeviceCode(ctx, &request)
	}
	if err != nil {
		return err
	}
	return presentPlanFlow(ctx, args.PlanId, browser, code, present)
}

// Wait on the same flow whose request the human saw.
func presentPlanFlow(ctx context.Context, id string, browser *PlanSigninBrowser, code *PlanSigninDeviceCode, present PlanPresenter) error {
	if browser != nil {
		defer browser.Close()
		if _, err := present(&PlanPresentation{Id: id, Url: browser.AuthorizationUrl(), RedirectUri: browser.RedirectUri(), ExpiresAtMs: browser.Request().expiresAt.UnixMilli()}); err != nil {
			return ErrConnectDeclined
		}
		_, err := browser.Wait(ctx)
		return confirmPlanAccount(ctx, id, err, present, browser.ConfirmReplace)
	}
	if code == nil {
		return ErrPlanSigninRefused
	}
	defer code.Close()
	if _, err := present(&PlanPresentation{Id: id, Url: code.VerificationUri(), UserCode: code.UserCode(), ExpiresAtMs: code.Deadline().UnixMilli()}); err != nil {
		return ErrConnectDeclined
	}
	_, err := code.Wait(ctx)
	return confirmPlanAccount(ctx, id, err, present, code.ConfirmReplace)
}

// The old and new accounts must both be visible before the replacement.
// A normal browser callback cannot double as a replacement confirmation.
func confirmPlanAccount(ctx context.Context, id string, err error, present PlanPresenter, confirm func(context.Context, SidecarActOrigin) (*PlanSigninResult, error)) error {
	var second *PlanSecondAccountError
	if !errors.As(err, &second) {
		return err
	}
	if second.PlanId != id || second.Standing == "" || second.New == "" {
		return ErrPlanSigninRefused
	}
	answer, err := present(&PlanPresentation{Id: id, Standing: second.Standing, New: second.New})
	if err != nil || answer != "replace" {
		return ErrConnectDeclined
	}
	result, err := confirm(ctx, SidecarActConfirmed)
	if err == nil && result.Ended != nil && !result.Ended.Revoked {
		// the new login is kept; the former one still stands at the company, where only the person can end it now
		err = ErrPlanNotRevoked
	}
	return err
}

// Changes the login of id on this device by the person's own act: DaemonMethodPlanDisconnect, or with on
// DaemonMethodPlanWait and DaemonMethodPlanBackground, or DaemonMethodPlanRetry. ErrPlanNotRevoked says that the login is
// gone from here and that the company could not be told.
func (self *Sidecar) ChangePlan(ctx context.Context, origin SidecarActOrigin, method string, id string, on bool) error {
	end, err := self.PlanEnd()
	if err != nil {
		return err
	}
	switch method {
	case DaemonMethodPlanDisconnect:
		ended, err := end.Disconnect(ctx, &PlanEndArgs{Origin: origin, PlanId: id, Anyway: true})
		if err == nil && !ended.Revoked && ended.How == PlanEndRevoked {
			err = ErrPlanNotRevoked
		}
		return err
	case DaemonMethodPlanWait:
		return end.SetLimitWait(ctx, origin, id, on)
	case DaemonMethodPlanBackground:
		return end.SetBackground(ctx, origin, id, on)
	case DaemonMethodPlanRetry:
		return end.Retry(ctx, origin, id)
	}
	return ErrPlanSigninRefused
}

// The desktop control wire and the app's remote backend share these names.
const (
	DaemonMethodPlanList       = "plan.ls"
	DaemonMethodPlanConnect    = "plan.connect"
	DaemonMethodPlanDisconnect = "plan.disconnect"
	DaemonMethodPlanWait       = "plan.wait"
	DaemonMethodPlanConfirm    = "plan.confirm"
	DaemonMethodPlanBackground = "plan.background"
	DaemonMethodPlanRetry      = "plan.retry"
	DaemonNotifyPlanSignin     = "plan.signin"
)

// A plan action names the service alone. The person chooses an exit in
// Models. A sign-in cannot override that selection with an arbitrary route.
type DaemonPlanParams struct {
	Confirmation string `json:"confirmation,omitempty"`
	Replace      bool   `json:"replace,omitempty"`
	Network      string `json:"network,omitempty"`
	// The member the app is signed in as: a device of another's is refused before anything is read or asked.
	// A terminal names none.
	ExpectedMemberId *Id    `json:"expected_member_id,omitempty"`
	Id               string `json:"id,omitempty"`
	Locale           string `json:"locale,omitempty"`
	NoticeAccepted   bool   `json:"notice_accepted,omitempty"`
	// Sign in with another account than the last one here.
	Another bool `json:"another,omitempty"`
	// The new value of plan.wait and plan.background.
	On bool `json:"on,omitempty"`
}

// The constant errors a plan's control method may answer.
func planControlErrors() []error {
	return []error{ErrPlanSigninRefused, ErrPlanNotConnected, ErrPlanNotRevoked, ErrPlanOff, ErrPlanCompanyRefused, ErrPlanNotEligible,
		ErrPlanNoPermission, ErrPlanAnotherAtLimit, ErrConnectDeclined, ErrConnectReplaced, ErrSidecarOtherMember, ErrPlanSigninExpired,
		ErrPlanSigninPlatform, ErrPlanSigninDenied, ErrPlanSigninLapsed, ErrPlanSigninFailed, ErrPlanAccountMismatch,
		ErrPlanSigninUnanswered, ErrPlanDeviceStore, ErrServiceEgressUnavailable, context.Canceled, context.DeadlineExceeded,
		ErrPlanLoginStands, ErrPlanSigninSpent, ErrPlanSigninRedirect, ErrPlanDiscovery, ErrPlanLoginChanged, ErrPlanVaultUnanswered}
}

// Why the vault that keeps the person's choices for plans can't be used for now, each a fixed text of our own.
var planVaultWaits = []error{ErrRecordVaultNotReady, ErrRecordVaultOtherDevice, ErrRecordVaultKeyWaiting, ErrRecordVaultKeyNoDevice}

// The constant error whose words another device's daemon sent, nil for any other text.
func PlanControlErrorOf(message string) error {
	for _, safe := range slices.Concat(planControlErrors(), planVaultWaits, storageOutOfReach) {
		if message == safe.Error() {
			return safe
		}
	}
	return nil
}

// A control error is deliberately independent of provider error text,
// callback values, decrypted credentials or host exceptions.
func PlanControlError(err error) error {
	if err == nil {
		return nil
	}
	for _, safe := range planControlErrors() {
		if errors.Is(err, safe) {
			return safe
		}
	}
	waits := !actOutcomeUnknown(err) && !actRefused(err)
	if waits {
		// the vault can't be used now: it refuses nothing, and it passes
		for _, waiting := range planVaultWaits {
			if errors.Is(err, waiting) {
				return waiting
			}
		}
	}
	var refusal *PlanRefusal
	if errors.As(err, &refusal) {
		switch refusal.Code {
		case PlanCodeNotAllowed:
			return ErrPlanNotEligible
		case PlanCodeUnreachable:
			return ErrPlanSigninUnanswered
		}
	}
	var notice *PlanNoticeRequiredError
	if errors.As(err, &notice) {
		return &PlanNoticeRequiredError{PlanId: PlanIdGrok, Text: PlanGrokNotice}
	}
	var disclosure *DisclosureRequiredError
	if errors.As(err, &disclosure) {
		return disclosure
	}
	if errors.Is(err, ErrConnectionDisconnectChanged) || errors.Is(err, errDeviceSealConflict) {
		return ErrPlanLoginChanged
	}
	if planVaultFailed(err) {
		return ErrPlanVaultUnanswered
	}
	if waits {
		for _, away := range storageOutOfReach {
			if errors.Is(err, away) {
				return away
			}
		}
	}
	return ErrPlanSigninRefused
}

// Whether err is the vault's or its key service's, a refusal or no answer. A person who is told that only a person signs
// in cannot do anything about one.
func planVaultFailed(err error) bool {
	// through an unsettled push too, which EvsErrorOf reads as no refusal
	var evs *EvsError
	var gkm *GkmError
	return errors.As(err, &evs) || errors.As(err, &gkm) || StoreUnanswered(err)
}

// A confirmed control method, for this computer's own grants alone.
const DaemonMethodPlanGateway = "plan.gateway"

// The answer names no credential and no account.
type DaemonPlanGatewayParams struct {
	Network string `json:"network,omitempty"`
	Plan    string `json:"plan"`
	Harness string `json:"harness"`
	On      bool   `json:"on"`
	Warning string `json:"warning"`
}

// The warning presented to the person by both CLI and desktop UI.
func PlanGatewayWarning(planId, harness string) (string, error) {
	app := map[string]string{HarnessModelsCodex: "Codex", HarnessModelsClaudeCode: "Claude Code"}[harness]
	plan := map[string]string{PlanIdChatGpt: "ChatGPT", PlanIdGrok: "Grok"}[planId]
	issuer := map[string]string{PlanIdChatGpt: "OpenAI", PlanIdGrok: "xAI"}[planId]
	if app == "" || plan == "" {
		return "", ErrPlanSigninRefused
	}
	return fmt.Sprintf("%s will use your %s plan through URnetwork. %s gives this login to one app, and may block your account for using it in another. URnetwork keeps a full, encrypted copy of these calls in your own vault.", app, plan, issuer), nil
}

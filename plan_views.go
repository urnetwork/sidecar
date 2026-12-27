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

// The last report of one desktop's switches. It grants nothing. Every
// request still checks the caller's actual token and grant on that machine.
type PlanGatewayReport struct {
	DeviceId  Id       `json:"device_id"`
	Harnesses []string `json:"harnesses"`
}

// One standing personal login, without a provider identifier or raw reply.
type PlanView struct {
	// A managed offer, scoped to this machine alone.
	Managed     *GooglePlanOffer    `json:"managed,omitempty"`
	Id          string              `json:"id"`
	Account     string              `json:"account"`
	State       ConnectionState     `json:"state"`
	Waiting     string              `json:"waiting,omitempty"`
	Limit       *PlanLimit          `json:"limit,omitempty"`
	WaitAtLimit bool                `json:"wait_at_limit"`
	Exit        ModelEgress         `json:"exit"`
	Harnesses   []string            `json:"harnesses"`
	Reports     []PlanGatewayReport `json:"reports,omitempty"`
}

// The desktop registers its own grant reader. Hosts without a gateway can
// show another device's report but have no local switch.
var planLocalHarnesses func(*Sidecar) (map[string][]string, error)

// Only the person's own logins, in the store's stable order.
func (self *Sidecar) PlanViews(ctx context.Context) ([]*PlanView, error) {
	store, err := self.PlanStore()
	if err != nil {
		return nil, err
	}
	me, memberId, err := store.member(false)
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
	views := []*PlanView{}
	for _, entry := range entries {
		if entry.Connection.State == ConnectionStateRemoved {
			continue
		}
		view := planViewOf(entry.Connection, me.SidecarId, grants)
		views = append(views, view)
	}
	return append(views, self.googlePlanViews(ctx)...), nil
}

// Project a login only through named fields. A missing seal is a waiting
// device, never an invitation to use a different credential.
func planViewOf(connection *Connection, deviceId Id, grants map[string][]string) *PlanView {
	login := connection.Plan
	view := &PlanView{Id: login.Id, State: connection.State, Exit: login.Egress, WaitAtLimit: login.WaitAtLimit, Harnesses: append([]string{}, grants[login.Id]...)}
	if connection.Account != nil {
		view.Account = connection.Account.Name
	}
	if connection.State == ConnectionStateLimited {
		view.Limit = &PlanLimit{Plan: login.Id, ResetAtMs: login.LimitedUntilMs, Wait: login.WaitAtLimit}
	}
	if len(connection.Tokens) == 0 || connection.Tokens[0].RefreshToken == nil || connection.Tokens[0].RefreshToken.Entry(deviceId) == nil {
		view.Waiting = ErrPlanWaitingForDevice.Error()
	}
	for _, report := range login.Reports {
		if report.DeviceId != deviceId {
			view.Reports = append(view.Reports, PlanGatewayReport{DeviceId: report.DeviceId, Harnesses: slices.Clone(report.Harnesses)})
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

// A phone supplies the captured redirect. On a desktop the company's page
// returns it to the daemon's loopback. A device code stays with its poller.
type PlanPresenter func(*PlanPresentation) (string, error)

// Start a new sign-in or a same-account replacement. The presenter never
// owns a flow. In particular, returning an error immediately closes it.
func (self *Sidecar) PresentPlanSignin(ctx context.Context, args *PlanSigninArgs, replace bool, present PlanPresenter) error {
	if args == nil || args.Origin != SidecarActConfirmed || !planLoginIdKnown(args.PlanId) || present == nil {
		return ErrPlanSigninRefused
	}
	if args.PlanId == PlanIdGrok && !args.NoticeAccepted {
		return &PlanNoticeRequiredError{PlanId: args.PlanId, Text: PlanGrokNotice}
	}
	var browser *PlanSigninBrowser
	var code *PlanSigninDeviceCode
	if replace {
		end, err := self.PlanEnd()
		if err != nil {
			return err
		}
		next, err := end.Replace(ctx, &PlanReplaceArgs{Origin: args.Origin, PlanId: args.PlanId, Locale: args.Locale, NoticeAccepted: args.NoticeAccepted, AppScheme: args.AppScheme})
		if err != nil {
			return err
		}
		browser, code = next.Browser, next.DeviceCode
	} else {
		signin, err := self.PlanSignin()
		if err != nil {
			return err
		}
		if !signin.settings.SignInOn {
			return ErrPlanSigninDark
		}
		request := *args
		request.Egress, err = self.modelPlanChoice(ctx, request.PlanId)
		if err != nil {
			return err
		}
		if request.PlanId == PlanIdChatGpt {
			browser, err = signin.BeginBrowser(ctx, &request)
		} else {
			code, err = signin.BeginDeviceCode(ctx, &request)
		}
		if err != nil {
			return err
		}
	}
	return presentPlanFlow(ctx, args.PlanId, browser, code, present)
}

// Wait on the same flow whose request the human saw.
func presentPlanFlow(ctx context.Context, id string, browser *PlanSigninBrowser, code *PlanSigninDeviceCode, present PlanPresenter) error {
	if browser != nil {
		defer browser.Close()
		callback, err := present(&PlanPresentation{Id: id, Url: browser.AuthorizationUrl(), RedirectUri: browser.RedirectUri(), ExpiresAtMs: browser.Request().expiresAt.UnixMilli()})
		if err != nil {
			return ErrConnectDeclined
		}
		if browser.Loopback() != nil {
			_, err = browser.Wait(ctx)
		} else {
			_, err = browser.Complete(ctx, callback)
		}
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
	_, err = confirm(ctx, SidecarActConfirmed)
	return err
}

// The desktop control wire and the app's remote backend share these names.
const (
	DaemonMethodPlanMachines   = "plan.google.machines"
	DaemonMethodPlanSetup      = "plan.google.setup"
	DaemonMethodPlanSandbox    = "plan.google.sandbox"
	DaemonMethodPlanList       = "plan.ls"
	DaemonMethodPlanConnect    = "plan.connect"
	DaemonMethodPlanReplace    = "plan.replace"
	DaemonMethodPlanDisconnect = "plan.disconnect"
	DaemonMethodPlanWait       = "plan.wait"
	DaemonMethodPlanConfirm    = "plan.confirm"
	DaemonNotifyPlanSignin     = "plan.signin"
)

// A plan action names the service alone. The person chooses an exit in
// Models. A sign-in cannot override that selection with an arbitrary route.
type DaemonPlanParams struct {
	// Only for a managed sign-in relay. Never persisted or logged.
	SandboxEnabled *bool  `json:"sandbox_enabled,omitempty"`
	Host           string `json:"host,omitempty"`
	Code           string `json:"code,omitempty"`
	Confirmation   string `json:"confirmation,omitempty"`
	Replace        bool   `json:"replace,omitempty"`
	Network        string `json:"network,omitempty"`
	// The member the app is signed in as: a device of another's is refused before anything is read or asked.
	// A terminal names none.
	ExpectedMemberId *Id    `json:"expected_member_id,omitempty"`
	Id               string `json:"id,omitempty"`
	Locale           string `json:"locale,omitempty"`
	NoticeAccepted   bool   `json:"notice_accepted,omitempty"`
	Wait             bool   `json:"wait,omitempty"`
}

// The constant errors a plan's control method may answer.
func planControlErrors() []error {
	return []error{ErrGooglePlanGateway, ErrGooglePlanVersion, ErrGooglePlanMachine, ErrGooglePlanRestart, ErrGooglePlanStopped, ErrPlanSigninDark, ErrPlanSigninRefused, ErrPlanNotConnected, ErrPlanNotRevoked, ErrPlanWaitingForDevice, ErrPlanEndNoCopy, ErrPlanOff, ErrConnectDeclined, ErrConnectReplaced, ErrSidecarOtherMember, ErrPlanSigninExpired, ErrPlanSigninPlatform, ErrPlanSigninDenied, ErrPlanSigninLapsed, ErrPlanSigninFailed, ErrPlanAccountMismatch, ErrPlanTierRefused, ErrPlanSigninUnanswered, ErrPlanSigninUnkept, ErrPlanSigninUnheard, ErrServiceEgressUnavailable, context.Canceled, context.DeadlineExceeded,
		ErrPlanLoginStands, ErrPlanSigninSpent, ErrPlanSigninRedirect, ErrPlanDiscovery, ErrPlanLoginChanged, ErrPlanVaultUnanswered}
}

// Why the vault that keeps the plans can't be used for now, each a fixed text of our own.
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
		// the vault that keeps the plans can't be used now: it refuses nothing, and it passes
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
			return ErrPlanTierRefused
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

// A confirmed control method. A phone can read the desktop's reports but
// cannot mutate a desktop grant through the person's shared models key.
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
	if planId == PlanIdGoogle {
		return "", ErrGooglePlanGateway
	}
	app := map[string]string{HarnessModelsCodex: "Codex", HarnessModelsClaudeCode: "Claude Code"}[harness]
	plan := map[string]string{PlanIdChatGpt: "ChatGPT", PlanIdGrok: "Grok"}[planId]
	issuer := map[string]string{PlanIdChatGpt: "OpenAI", PlanIdGrok: "xAI"}[planId]
	if app == "" || plan == "" {
		return "", ErrPlanSigninRefused
	}
	return fmt.Sprintf("%s will use your %s plan through URnetwork. %s gives this login to one app, and may block your account for using it in another. URnetwork keeps a full, encrypted copy of these calls in your own vault.", app, plan, issuer), nil
}

//go:build !ios_extension && !sidecar_http

// The two-step sign-in relay and whole-task API on the asking device.
// Only Google's own HTTPS address moves out. The one code goes straight
// back to the attached machine, outside the vault and the run record.
package sidecar

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The sign-in relay accepts only this exact accounts host, without port or suffix.
const googlePlanSignInHost = "accounts.google.com"

// The sign-in address printed by the pinned release. Never use a page
// URL, a redirect given by the requesting app or an install command here.
func googlePlanSignInUrl(text string) bool {
	address, err := url.Parse(text)
	if err != nil {
		return false
	}
	query, err := url.ParseQuery(address.RawQuery)
	if err != nil || query.Has("code") || query.Has("access_token") || query.Has("refresh_token") || query.Has("id_token") {
		return false
	}
	return address.Scheme == "https" && address.Host == googlePlanSignInHost &&
		address.User == nil && address.Fragment == "" && address.Path != "" && !strings.ContainsAny(text, "\r\n\t")
}

// Never turn the relay into a multiline terminal, a shell or a clipboard.
func googlePlanCode(text string) bool {
	if text == "" || len(text) > DefaultPlanSettings().DefinitionMaxStringByteCount {
		return false
	}
	for _, ch := range text {
		if ch < '!' || ch > '~' {
			return false
		}
	}
	return true
}

// The trusted UI calls this only on a person's act. Disconnect still works
// after a signed policy has turned off new runs.
func (self *Sidecar) GooglePlanControl(ctx context.Context, origin SidecarActOrigin, method string, args *DaemonPlanParams) (*GooglePlanChallenge, error) {
	if origin != SidecarActConfirmed || args == nil || args.Id != PlanIdGoogle || strings.ContainsAny(args.Host, "\r\n\t") ||
		method != DaemonMethodPlanConnect && method != DaemonMethodPlanDisconnect && method != DaemonMethodPlanSetup && method != DaemonMethodPlanSandbox ||
		method != DaemonMethodPlanSandbox && args.SandboxEnabled != nil {
		return nil, ErrPlanSigninRefused
	}
	link := self.googlePlanLink()
	if link == nil {
		return nil, ErrPlanSigninDark
	}
	end, err := self.PlanEnd()
	if err != nil {
		return nil, err
	}
	if _, _, err := end.who(origin); err != nil {
		return nil, err
	}
	if method == DaemonMethodPlanDisconnect {
		if args.Code != "" {
			return nil, ErrPlanSigninRefused
		}
		return &GooglePlanChallenge{Host: args.Host}, link.Disconnect(ctx, args.Host)
	}
	if _, err := self.googlePlanPolicy(ctx); err != nil {
		return nil, err
	}
	if method == DaemonMethodPlanSetup || method == DaemonMethodPlanSandbox {
		return self.changeGoogleMachine(ctx, link, method, args)
	}
	if args.Code != "" {
		if _, ok := googlePlanMachineId(args.Host); !ok || !googlePlanCode(args.Code) {
			return nil, ErrPlanSigninRefused
		}
		return &GooglePlanChallenge{Host: args.Host}, link.SendCode(ctx, args.Host, args.Code)
	}
	challenge, err := link.Begin(ctx, args.Host)
	if err != nil {
		return nil, err
	}
	// A CLI label is resolved by the authenticated host. For the SDK,
	// the requested machine id and the reply must already match.
	if challenge == nil || !challenge.ValidFor(challenge.Host) {
		return nil, ErrPlanSigninRefused
	}
	if _, exact := googlePlanMachineId(args.Host); exact && args.Host != challenge.Host {
		return nil, ErrPlanSigninRefused
	}
	return challenge, nil
}

// Resolve a machine's own reported model and thinking level. A raw model
// name alone is neither a choice of machine nor an inference request.
func googlePlanSelection(offer *GooglePlanOffer, task *GooglePlanTask) (string, error) {
	if offer == nil || task == nil || task.MachineId != offer.MachineId || task.RunId == (Id{}) ||
		strings.TrimSpace(task.Task) == "" || !googlePlanEffort(task.Effort) {
		return "", ErrGooglePlanMachine
	}
	for _, model := range offer.Models {
		if model.By == "session" && model.Id == task.Model && slices.Contains(model.Efforts, task.Effort) {
			name := PlanIdGoogle + "-" + model.Id + "-" + string(task.Effort)
			if _, err := InferParseModelName(name, DefaultInferSettings()); err == nil {
				return name, nil
			}
		}
	}
	return "", ErrGooglePlanMachine
}

// An attached run's own origin, including its program approval and taint,
// travels on the authenticated link. Nothing in the task can change it.
func (self *Sidecar) RunGooglePlanTask(ctx context.Context, task *GooglePlanTask) (*GooglePlanEvent, error) {
	link := self.googlePlanLink()
	if link == nil {
		return nil, ErrPlanSigninDark
	}
	if task == nil || task.MachineId == (Id{}) {
		return nil, ErrGooglePlanMachine
	}
	definition, err := self.googlePlanPolicy(ctx)
	if err != nil {
		return nil, err
	}
	offers, err := link.Offers(ctx)
	if err != nil {
		return nil, ErrGooglePlanMachine
	}
	offer, err := GooglePlanChoose(offers, Id{}, Id{}, task.MachineId)
	if err != nil {
		return nil, err
	}
	if err := offer.eligible(self.clock.Now(), definition.LeastVersion, DefaultGooglePlanSettings()); err != nil {
		return nil, err
	}
	name, err := googlePlanSelection(offer, task)
	if err != nil {
		return nil, err
	}
	key, err := self.ModelsKey(ctx)
	if err != nil {
		return nil, err
	}
	view, err := self.ComputePolicy()
	if err != nil {
		return nil, err
	}
	if err := googlePlanAllows(key, view.NetworkModels(), name, offer); err != nil {
		return nil, err
	}
	result, err := link.Run(ctx, task)
	if err != nil {
		return nil, err
	}
	if result == nil || result.RunId != task.RunId {
		return nil, ErrGooglePlanProtocol
	}
	answer := *result
	answer.Untrusted, answer.ContextPartial = true, true
	return &answer, nil
}

// No writable settings or harness-grant fields reach these rows.
func (self *Sidecar) googlePlanViews(ctx context.Context) []*PlanView {
	link := self.googlePlanLink()
	if link == nil {
		return nil
	}
	offers, err := link.Offers(ctx)
	if err != nil {
		return nil
	}
	now, settings := self.clock.Now(), DefaultGooglePlanSettings()
	views := []*PlanView{}
	for _, offer := range offers {
		if offer == nil || offer.Session != GooglePlanSession || now.Sub(time.UnixMilli(offer.UpdatedAtMs)) >= settings.DropAfter {
			continue
		}
		view := &PlanView{Id: PlanIdGoogle, Managed: offer, Account: offer.Account, Exit: offer.exit(), State: ConnectionStateActive}
		if offer.Unavailable != "" || now.Sub(time.UnixMilli(offer.UpdatedAtMs)) >= settings.GreyAfter {
			view.State = ConnectionStateOff
			view.Waiting = offer.Unavailable
			if view.Waiting == "" {
				view.Waiting = ErrGooglePlanMachine.Error()
			}
		}
		views = append(views, view)
	}
	return views
}

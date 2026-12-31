//go:build !ios_extension && !sidecar_http

// One model call's route (§30.8). A retry opens the same kind of window, to the
// same country, named device or pinned provider. Only a direct model call on
// automatic egress can prefer a different provider from its preceding call.
package sidecar

import (
	"context"
	"crypto/x509"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The selected route was unavailable throughout the wait. The caller may offer
// the person other choices. No attempt was made to choose one for them.
type ModelEgressUnavailable struct {
	Choice ModelEgress
}

// The person's choice, without the dialer's error. The code, egress_unavailable, is the failed call's own, which its
// reader prints before this.
func (self *ModelEgressUnavailable) Error() string {
	exit := "The exit " + HarnessSanitizeLine(string(self.Choice))
	switch self.Choice {
	case ModelEgressAuto:
		exit = "URnetwork's automatic exit"
	case ModelEgressDevice:
		exit = "This device's own connection"
	}
	return exit + " isn't available now. Try again, or choose this device, URnetwork or another exit."
}

// One admission's route, held unchanged across attempts.
type modelEgressRequest struct {
	choice   ModelEgress
	provider string
	plan     bool
	pin      *ServiceExit
	avoid    *Id
}

// A model call's window over the device and network routes. The policy and
// device name are read again on every attempt, before and after opening it.
type ModelEgressDialer struct {
	clock    Clock
	settings *PlanSettings
	route    func(context.Context, *modelEgressRequest) (ServiceEgressDialer, string, error)
	// The roots a plan's company must chain to, read with each request. Nil, or a nil answer, takes the system's.
	roots func() (*x509.CertPool, error)
}

// This device's shared route checks for plan and direct model calls.
func (self *Sidecar) ModelEgressDialer() *ModelEgressDialer {
	return &ModelEgressDialer{clock: self.clock, settings: self.planSettings(), route: self.modelEgressRoute, roots: self.modelEgressRoots}
}

// The roots this Sidecar's service connections trust, so a plan's company is judged by the same ones.
func (self *Sidecar) modelEgressRoots() (*x509.CertPool, error) {
	service, err := self.ServiceEgress()
	if err != nil {
		return nil, err
	}
	return service.rootCAs, nil
}

// The exact device named by target, refusing a missing or ambiguous name.
func modelExitId(names map[Id]string, target string) (Id, bool) {
	var selected Id
	for id, name := range names {
		if name != target {
			continue
		}
		if selected != (Id{}) || id == (Id{}) {
			return Id{}, false
		}
		selected = id
	}
	return selected, selected != (Id{})
}

// The local route must still agree with the member's selection and the network's
// installed permission. Direct uses the device stack, including its VPN (QD-1775).
func (self *Sidecar) modelEgressRoute(ctx context.Context, request *modelEgressRequest) (ServiceEgressDialer, string, error) {
	read, err := self.ModelsKey(ctx)
	page := modelEgressInPage || (request.plan && self.modelEgressPage())
	if err != nil || read.Unreadable || read.Key.modelEgressOnLeg(request.provider, request.plan, page) != request.choice {
		return nil, "", ErrServiceEgressUnavailable
	}
	state, installed, err := self.settledPolicySnapshot(ctx)
	if err != nil {
		return nil, "", err
	}
	now := self.clock.Now()
	if _, standing := state.standingSidecar(installed.self.Id, now.UnixMilli()); !standing {
		return nil, "", ErrComputePolicyUnread
	}
	view := NewComputePolicyView(installed.local.Compute, state.AuthFeatureOn(AuthFeatureComputePolicy))
	if !view.ModelEgressPolicy().allows(request.choice) {
		return nil, "", ErrServiceEgressUnavailable
	}
	kind, target, _ := request.choice.parts()
	var selector string
	switch kind {
	case "device":
		if configRowEnclave(state.SidecarRow(installed.self.Id)) {
			if !self.webFetchEnclave() || self.fetchEnclaveRefusal() != nil {
				return nil, "", ErrServiceEgressUnavailable
			}
			return &modelEnclaveLocalDialer{open: self.fetchSessionOpener(nil)}, installed.self.Id.String(), nil
		}
		if page {
			return nil, "", ErrServiceEgressUnavailable
		}
	case "auto":
		if installed.state.EgressMode(installed.self) != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO {
			return nil, "", ErrServiceEgressUnavailable
		}
	case "exit", "enclave":
		var names map[Id]string
		if kind == "enclave" {
			names, err = self.modelEnclaveNames(ctx, state, installed.self.Id)
		} else {
			names, err = self.computeConfigSidecarNames(ctx)
		}
		if err != nil {
			return nil, "", err
		}
		id, found := modelExitId(names, target)
		if !found || id == installed.self.Id {
			return nil, "", ErrServiceEgressUnavailable
		}
		if _, standing := state.standingSidecar(id, now.UnixMilli()); !standing {
			return nil, "", ErrServiceEgressUnavailable
		}
		if kind == "enclave" {
			if !modelEnclavePair(state, installed.self.Id, id, now) {
				return nil, "", ErrServiceEgressUnavailable
			}
			return &modelEnclaveDialer{sidecar: self, target: id, choice: request.choice}, id.String(), nil
		}
		rules := installed.state.ExitRules(installed.self, AclSidecarSubject(id), now)
		if !slices.ContainsFunc(rules, func(rule AclReachRule) bool { return rule.Internet }) {
			return nil, "", ErrServiceEgressUnavailable
		}
		selector = AclSelector{Kind: AclSelectorSidecar, Id: id}.String()
	default:
		return nil, "", ErrServiceEgressUnavailable
	}
	service, err := self.ServiceEgress()
	if err != nil {
		return nil, "", err
	}
	return service.dialer, selector, nil
}

// No local model opens a session. Bound both the opening and the interval
// between attempts by the one caller's clock. Keep a named device fixed even
// if the name is reassigned during the wait.
func (self *ModelEgressDialer) open(ctx context.Context, request *modelEgressRequest) (ServiceEgressDialSession, error) {
	unavailable := &ModelEgressUnavailable{Choice: request.choice}
	if !request.choice.valid() || request.provider == computeLocalProvider {
		return nil, unavailable
	}
	end := self.clock.Now().Add(self.settings.EgressWaitMax)
	if self.settings.EgressWaitMax <= 0 {
		// one attempt, by its dialer's own bounds
		return self.openUntil(ctx, ctx, request, end)
	}
	wait := &HarnessWait{Row: "K-88", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "the exit chosen for this model", Deadline: end}
	return waitForWork(ctx, self.clock, wait, func(openCtx context.Context) (ServiceEgressDialSession, error) {
		return self.openUntil(ctx, openCtx, request, end)
	})
}

// Attempts until end within openCtx, which ends then or with ctx, the caller's.
func (self *ModelEgressDialer) openUntil(ctx context.Context, openCtx context.Context, request *modelEgressRequest, end time.Time) (ServiceEgressDialSession, error) {
	unavailable := &ModelEgressUnavailable{Choice: request.choice}
	interval := self.settings.EgressRetryInterval
	var heldSelector string
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if openCtx.Err() != nil {
			return nil, unavailable
		}
		dialer, selector, err := self.route(openCtx, request)
		if err == nil && (heldSelector == "" || heldSelector == selector) {
			heldSelector = selector
			session, err := self.attempt(openCtx, request, dialer, selector)
			if err == nil {
				_, current, err := self.route(openCtx, request)
				if err == nil && current == selector && openCtx.Err() == nil {
					return session, nil
				}
				session.Close()
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		left := end.Sub(self.clock.Now())
		if left <= 0 || interval <= 0 {
			return nil, unavailable
		}
		select {
		case <-openCtx.Done():
		case <-self.clock.After(min(interval, left)):
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !self.clock.Now().Before(end) {
			return nil, unavailable
		}
	}
}

// One attempt. Check the provider id and country of the window itself before
// allowing any DNS lookup or connection to leave by it.
func (self *ModelEgressDialer) attempt(ctx context.Context, request *modelEgressRequest, dialer ServiceEgressDialer, selector string) (ServiceEgressDialSession, error) {
	kind, target, _ := request.choice.parts()
	args := &ServiceEgressDialArgs{Model: true}
	switch kind {
	case "device":
		args.Egress = AclComputeEgressDirect
	case "auto":
		args.Egress = AclComputeEgressAuto
		args.RequiredCountry = target
		if request.pin != nil {
			args.ClientId = &request.pin.ClientId
		} else if request.avoid != nil && !request.plan {
			args.Exclude = []Id{*request.avoid}
		}
	case "exit", "enclave":
		if selector == "" {
			return nil, ErrServiceEgressUnavailable
		}
		args.Egress, args.Exit = AclComputeEgressExits, selector
	default:
		return nil, ErrServiceEgressUnavailable
	}
	session, err := dialer.Session(ctx, args)
	if err != nil && len(args.Exclude) > 0 && ctx.Err() == nil {
		session, err = dialer.Session(ctx, &ServiceEgressDialArgs{Egress: AclComputeEgressAuto, RequiredCountry: target, Model: true})
	}
	if err != nil {
		return nil, err
	}
	if kind == "auto" {
		id, country := session.Exit()
		if (request.plan && id == (Id{})) || (request.pin != nil && request.pin.ClientId != id) || (target != "" && !strings.EqualFold(target, country)) {
			session.Close()
			return nil, ErrServiceEgressUnavailable
		}
	}
	return session, nil
}

// The chosen exits the daemon's next compile may link. A missing models key,
// an unreadable config or an ambiguous device name contributes no link.
func (self *Sidecar) ModelExitIds(ctx context.Context) []Id {
	read, err := self.ModelsKey(ctx)
	if err != nil || read.Unreadable || read.Key == nil || len(read.Key.Egress) == 0 {
		return nil
	}
	names, err := self.computeConfigSidecarNames(ctx)
	if err != nil {
		return nil
	}
	var ids []Id
	for _, choice := range read.Key.Egress {
		kind, target, _ := choice.parts()
		if kind != "exit" {
			continue
		}
		if id, found := modelExitId(names, target); found {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, Id.Cmp)
	return slices.Compact(ids)
}

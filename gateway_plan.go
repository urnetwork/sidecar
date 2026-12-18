//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A plan's switch lives in this desktop's sealed gateway grants (§30.10).
// Authenticate the original token again before asking a plan, and count one
// dispatch per real call, including those whose original caller has left.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
)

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
	app := map[string]string{HarnessModelsCodex: "Codex", HarnessModelsClaudeCode: "Claude Code"}[harness]
	plan := map[string]string{PlanIdChatGpt: "ChatGPT", PlanIdGrok: "Grok"}[planId]
	issuer := map[string]string{PlanIdChatGpt: "OpenAI", PlanIdGrok: "xAI"}[planId]
	if app == "" || plan == "" {
		return "", ErrGatewayGrantInvalid
	}
	return fmt.Sprintf("%s will use your %s plan through URnetwork. %s gives this login to one app, and may block your account for using it in another. URnetwork keeps a full, encrypted copy of these calls in your own vault.", app, plan, issuer), nil
}

// The host's own active desktop login. An enclave or unknown host is closed.
func (self *Sidecar) gatewayPlanDevice() bool {
	store, err := self.PlanStore()
	if err != nil || store.enclave() {
		return false
	}
	_, _, err = store.member(false)
	return err == nil
}

// Change all existing grants of the named program on this device. Making or
// updating a grant has no parameter that can enable an additional plan.
func (self *GatewayGrantStore) setPlan(ctx context.Context, origin SidecarActOrigin, args *DaemonPlanGatewayParams) error {
	if args == nil || origin != SidecarActConfirmed || self.planDevice == nil || !self.planDevice() {
		return ErrPlanSigninRefused
	}
	warning, err := PlanGatewayWarning(args.Plan, args.Harness)
	if err != nil || args.On && args.Warning != warning {
		return ErrPlanSigninRefused
	}
	now := self.clock.Now()
	return self.change(func(grants []*GatewayGrant, tokens map[[sha256.Size]byte]*GatewayTokenRecord) ([]*GatewayGrant, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		found := false
		for _, grant := range grants {
			if grant.Harness != args.Harness || args.On && !grant.standsAt(now) {
				continue
			}
			found = true
			grant.Plans = slices.DeleteFunc(grant.Plans, func(plan string) bool { return plan == args.Plan })
			if args.On {
				grant.Plans = append(grant.Plans, args.Plan)
			}
		}
		if !found {
			return nil, ErrGatewayGrantUnknown
		}
		return grants, nil
	})
}

// Only the approval-capable person can update these switches, and only for
// their own active login. Turning a switch off also works after disconnect.
func (self *Sidecar) SetPlanGateway(ctx context.Context, origin SidecarActOrigin, args *DaemonPlanGatewayParams) error {
	if args == nil || origin != SidecarActConfirmed {
		return ErrPlanSigninRefused
	}
	end, err := self.PlanEnd()
	if err != nil {
		return err
	}
	_, memberId, err := end.who(origin)
	if err != nil {
		return err
	}
	if args.On {
		if _, err := end.login(ctx, memberId, args.Plan, false); err != nil {
			return err
		}
	}
	grants, err := self.GatewayGrants()
	if err != nil {
		return err
	}
	return grants.setPlan(ctx, origin, args)
}

// The CLI registers the guarded method after attaching its process check.
func DaemonPlanGatewayMethod() *DaemonMethod {
	return &DaemonMethod{Name: DaemonMethodPlanGateway, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		var args DaemonPlanGatewayParams
		if call == nil || !call.Confirmed || call.Sidecar == nil || decodeDaemonSocketParams(call, &args) != nil {
			return nil, ErrPlanSigninRefused
		}
		if err := call.Sidecar.SetPlanGateway(ctx, SidecarActConfirmed, &args); err != nil {
			return nil, err
		}
		return struct{}{}, nil
	}}
}

// The socket peer is authoritative. Proxy headers cannot make a nonlocal
// connection local, and a caller with no known address stays refused.
func gatewayPlanLoopback(remote string) bool {
	peer, err := netip.ParseAddrPort(remote)
	return err == nil && peer.Addr().Unmap().IsLoopback()
}

// Read current authority, never the stale copy held by an in-flight request.
func (self *GatewayCaller) allowsPlan(planId string) bool {
	if self == nil || !self.loopback || !planLoginIdKnown(planId) || self.Store == nil || self.Grant == nil || self.Token == nil ||
		len(self.Token.Sha256) != sha256.Size || self.Store.planDevice == nil || !self.Store.planDevice() {
		return false
	}
	grant, _, err := self.Store.Authenticate([sha256.Size]byte(self.Token.Sha256))
	return err == nil && grant.GrantId == self.Grant.GrantId && grant.Harness == self.Grant.Harness && slices.Contains(grant.Plans, planId)
}

// Counters are per device, harness and subscription across all agent labels.
type gatewayPlanKey struct{ plan, harness string }

// Reserve capacity only for a new upstream call. A joined retry reuses its
// original reservation. No external work runs under the slot lock.
func (self *GatewayCaller) openPlan(planId string) (func(), error) {
	if !self.allowsPlan(planId) {
		return nil, ErrPlanSigninRefused
	}
	key := gatewayPlanKey{plan: planId, harness: self.Grant.Harness}
	store := self.Store
	store.stateLock.Lock()
	defer store.stateLock.Unlock()
	if store.planCounts[key] >= store.planCallMax {
		return nil, errGatewayPlanBusy
	}
	if store.planCounts == nil {
		store.planCounts = map[gatewayPlanKey]int{}
	}
	store.planCounts[key]++
	return sync.OnceFunc(func() {
		store.stateLock.Lock()
		defer store.stateLock.Unlock()
		store.planCounts[key]--
		if store.planCounts[key] == 0 {
			delete(store.planCounts, key)
		}
	}), nil
}

// A temporary concurrency refusal, independent of the plan's usage reset.
var errGatewayPlanBusy = errors.New("this harness already has the maximum number of plan calls in progress")

//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Desktop plan control methods. The CLI installs these on its network
// daemon with the same peer process check used by connected services.
package sidecar

import (
	"context"
	"crypto/rand"
	"slices"
)

// The local sealed grants are the only authoritative source on this desktop.
func init() {
	planLocalHarnesses = func(local *Sidecar) (map[string][]string, error) {
		store, err := local.GatewayGrants()
		if err != nil {
			return nil, err
		}
		views, err := store.Views(Id{})
		if err != nil {
			return nil, err
		}
		result := map[string][]string{}
		for _, view := range views {
			for _, id := range view.Grant.Plans {
				if !slices.Contains(result[id], view.Grant.Harness) {
					result[id] = append(result[id], view.Grant.Harness)
				}
			}
		}
		return result, nil
	}
}

// A switch report is advisory. Change it only on the current login, leaving
// any concurrent replacement and the other machines' reports alone.
func (self *Sidecar) reportPlanSwitches(ctx context.Context, end *PlanEnd, deviceId, memberId Id, id string) error {
	entry, err := end.login(ctx, memberId, id, false)
	if err == ErrPlanNotConnected {
		return nil
	}
	if err != nil {
		return err
	}
	grants, err := planLocalHarnesses(self)
	if err != nil {
		return err
	}
	_, err = end.ender.store.Update(ctx, entry.RepoId, func(connection *Connection) (*Connection, error) {
		if connection.State == ConnectionStateRemoved || connection.Plan.Id != id {
			return nil, ErrPlanNotConnected
		}
		reports := slices.DeleteFunc(connection.Plan.Reports, func(report PlanGatewayReport) bool { return report.DeviceId == deviceId })
		if len(grants[id]) > 0 {
			reports = append(reports, PlanGatewayReport{DeviceId: deviceId, Harnesses: slices.Clone(grants[id])})
		}
		connection.Plan.Reports = reports
		return connection, nil
	})
	return err
}

// Only an account listing is a read. No plan method is a tool, MCP
// capability, container socket handler or native-host relay.
func DaemonPlanMethods() []*DaemonMethod {
	methods := []*DaemonMethod{}
	attempts := newDaemonConnectionAttempts()
	for _, name := range []string{DaemonMethodPlanList, DaemonMethodPlanMachines, DaemonMethodPlanSetup, DaemonMethodPlanSandbox, DaemonMethodPlanConnect, DaemonMethodPlanReplace, DaemonMethodPlanDisconnect, DaemonMethodPlanWait, DaemonMethodPlanConfirm} {
		methods = append(methods, &DaemonMethod{Name: name, Network: true, Confirm: name != DaemonMethodPlanList, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			answer, err := daemonPlanAction(ctx, name, call, attempts)
			return answer, PlanControlError(err)
		}})
	}
	return append(methods, DaemonPlanGatewayMethod(), daemonPlanEnclaveMethod())
}

// Stop the sign-in and destroy its verifier as soon as the caller leaves.
func daemonPlanAction(ctx context.Context, method string, call *DaemonCall, attempts *daemonConnectionAttempts) (any, error) {
	var args DaemonPlanParams
	if call == nil || call.Sidecar == nil || decodeDaemonSocketParams(call, &args) != nil {
		return nil, ErrPlanSigninRefused
	}
	if method == DaemonMethodPlanList {
		return call.Sidecar.PlanViews(ctx)
	}
	if daemonConnectionOrigin(call) != SidecarActConfirmed {
		// a person's alone: a session that acts as an agent and a container's never count as confirmed
		return nil, ErrPlanSigninRefused
	}
	if args.ExpectedMemberId != nil {
		store, err := call.Sidecar.PlanStore()
		if err != nil {
			return nil, err
		}
		me, _, err := store.member(false)
		if err != nil {
			return nil, err
		}
		if me.MemberId == nil || *me.MemberId != *args.ExpectedMemberId {
			return nil, ErrSidecarOtherMember
		}
	}
	if args.Id == PlanIdGoogle && method == DaemonMethodPlanMachines {
		if args.Code != "" || args.Host != "" || args.SandboxEnabled != nil {
			return nil, ErrPlanSigninRefused
		}
		return call.Sidecar.GooglePlanMachines(ctx, SidecarActConfirmed)
	}
	if args.Id == PlanIdGoogle {
		return call.Sidecar.GooglePlanControl(ctx, SidecarActConfirmed, method, &args)
	}
	if !planLoginIdKnown(args.Id) || args.Code != "" || args.Host != "" || args.SandboxEnabled != nil {
		return nil, ErrPlanSigninRefused
	}
	switch method {
	case DaemonMethodPlanConfirm:
		plans, err := sidecarComputeComponent[sidecarPlans](call.Sidecar, planComponentName)
		if err != nil {
			return nil, err
		}
		return struct{}{}, plans.answerPlanAccount(args.Id, args.Confirmation, args.Replace)
	case DaemonMethodPlanDisconnect, DaemonMethodPlanWait:
		end, err := call.Sidecar.PlanEnd()
		if err != nil {
			return nil, err
		}
		if method == DaemonMethodPlanWait {
			return struct{}{}, end.SetLimitWait(ctx, SidecarActConfirmed, args.Id, args.Wait)
		}
		return end.Disconnect(ctx, &PlanEndArgs{Origin: SidecarActConfirmed, PlanId: args.Id})
	case DaemonMethodPlanConnect, DaemonMethodPlanReplace:
		if call.Notify == nil {
			return nil, ErrPlanSigninRefused
		}
		callerCtx, end := daemonConnectionCallerContext(ctx, call)
		defer end()
		session, cancel := context.WithCancelCause(callerCtx)
		defer cancel(nil)
		// its page stands open from its first notice on, and another one's ends it
		leave := func() {}
		defer func() { leave() }()
		signin := &PlanSigninArgs{Origin: SidecarActConfirmed, PlanId: args.Id, Locale: args.Locale, NoticeAccepted: args.NoticeAccepted}
		err := call.Sidecar.PresentPlanSignin(session, signin, method == DaemonMethodPlanReplace, func(page *PlanPresentation) (string, error) {
			if page.Standing == "" {
				replaced, left := attempts.open(call.Sidecar)
				leave = left
				go func() {
					select {
					case <-replaced:
						cancel(ErrConnectReplaced)
					case <-session.Done():
					}
				}()
				return "", call.Notify(DaemonNotifyPlanSignin, page)
			}
			plans, err := sidecarComputeComponent[sidecarPlans](call.Sidecar, planComponentName)
			if err != nil {
				return "", err
			}
			return plans.askPlanAccount(session, page, call.Notify)
		})
		if err != nil && context.Cause(session) == ErrConnectReplaced {
			err = ErrConnectReplaced
		}
		return struct{}{}, err
	}
	return nil, ErrPlanSigninRefused
}

// A second confirmed call is required to replace an existing account.
// The pending answer belongs to this network and expires with the caller.
func (self *sidecarPlans) askPlanAccount(ctx context.Context, page *PlanPresentation, notify func(string, any) error) (string, error) {
	settings := self.settings
	if settings == nil {
		settings = DefaultPlanSettings()
	}
	ctx, cancel := context.WithTimeout(ctx, settings.DeviceCodeWaitMax)
	defer cancel()
	// the person's time over the two accounts, which ends there, is none of the request's own work (§5.8)
	defer pauseRequest(ctx)()
	page.Confirmation = rand.Text()
	key := page.Id + "/" + page.Confirmation
	decision := make(chan bool, 1)
	self.decisionLock.Lock()
	if self.decisions == nil {
		self.decisions = map[string]chan bool{}
	}
	self.decisions[key] = decision
	self.decisionLock.Unlock()
	defer func() {
		self.decisionLock.Lock()
		defer self.decisionLock.Unlock()
		delete(self.decisions, key)
	}()
	if err := notify(DaemonNotifyPlanSignin, page); err != nil {
		return "", err
	}
	select {
	case accepted := <-decision:
		if accepted {
			return "replace", nil
		}
		return "", ErrConnectDeclined
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// Consume the decision exactly once, without holding the lock while sending.
func (self *sidecarPlans) answerPlanAccount(id, confirmation string, replace bool) error {
	key := id + "/" + confirmation
	self.decisionLock.Lock()
	decision := self.decisions[key]
	delete(self.decisions, key)
	self.decisionLock.Unlock()
	if decision == nil {
		return ErrPlanSigninRefused
	}
	decision <- replace
	return nil
}

// The guarded local control method for the per-enclave choice.
const DaemonMethodPlanEnclave = "plan.enclave"

// Confirm and process ancestry are both required by the registering daemon.
func daemonPlanEnclaveMethod() *DaemonMethod {
	return &DaemonMethod{Name: DaemonMethodPlanEnclave, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		var args DaemonPlanEnclaveParams
		if call == nil || !call.Confirmed || call.Sidecar == nil || decodeDaemonSocketParams(call, &args) != nil {
			return nil, ErrPlanSigninRefused
		}
		if err := call.Sidecar.SetPlanEnclaveCopy(ctx, SidecarActConfirmed, &args); err != nil {
			return nil, PlanControlError(err)
		}
		return struct{}{}, nil
	}}
}

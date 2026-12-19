//go:build !ios_extension && !sidecar_http

// Computer and enclave choices on the authenticated account screen (§46.6).
// The host identifier in a control is a signed machine identity. A display
// name never grants access to a machine.
package sidecar

import (
	"context"
	"strings"
)

// A machine's checked state before a login exists. An install command has
// no current release pin and stays absent until that gate is implemented.
type GooglePlanMachineView struct {
	MachineId      string `json:"machine_id"`
	ManagedHost    string `json:"managed_host"`
	Enclave        bool   `json:"enclave"`
	Incarnation    string `json:"incarnation,omitempty"`
	Restarted      bool   `json:"restarted"`
	Local          bool   `json:"local"`
	State          string `json:"state"`
	Version        string `json:"version,omitempty"`
	Account        string `json:"account,omitempty"`
	Plan           string `json:"plan,omitempty"`
	CanSetup       bool   `json:"can_setup"`
	SandboxEnabled bool   `json:"sandbox_enabled"`
}

// The authenticated attached host lists only member-owned runtime devices.
// An agent, model or offer cannot supply one of these operations.
type GooglePlanManagement interface {
	Machines(context.Context) ([]*GooglePlanMachineView, error)
	SetupMachine(context.Context, Id, Id) (*GooglePlanChallenge, error)
	SetMachineSandbox(context.Context, Id, Id, bool) error
}

// Require a canonical nonzero writer. In particular, two hosts with the
// same label are not interchangeable.
func googlePlanMachineId(name string) (Id, bool) {
	id, err := ParseId(name)
	return id, err == nil && id != (Id{}) && id.String() == name
}

// The UI rechecks the same closed presentation as the authenticated host.
// No free-form command, callback, provider error or credential is admitted.
func (self *GooglePlanMachineView) Valid() bool {
	if self == nil {
		return false
	}
	if _, ok := googlePlanMachineId(self.MachineId); !ok {
		return false
	}
	if self.Enclave {
		if _, ok := googlePlanMachineId(self.Incarnation); !ok || self.Local {
			return false
		}
	} else if self.Incarnation != "" || self.Restarted || self.CanSetup {
		return false
	}
	if strings.TrimSpace(self.ManagedHost) == "" {
		return false
	}
	for _, label := range []string{self.ManagedHost, self.Version, self.Account, self.Plan} {
		if len(label) > DefaultPlanSettings().DefinitionMaxStringByteCount || HarnessSanitizeLine(label) != label {
			return false
		}
	}
	if self.CanSetup && self.State != "not_found" && self.State != "too_old" {
		return false
	}
	if self.State == "signed_in" {
		return self.Account != "" && !self.Restarted
	}
	if self.Account != "" || self.Plan != "" {
		return false
	}
	switch self.State {
	case "not_found", "too_old", "signed_out", "stopped", "unavailable":
		return true
	}
	return false
}

// Same personal authority as sign-in. Neither the list nor a failed query
// runs the executable, touches a login or starts a conformance probe.
func (self *Sidecar) GooglePlanMachines(ctx context.Context, origin SidecarActOrigin) ([]*GooglePlanMachineView, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrPlanSigninRefused
	}
	management, ok := self.googlePlanLink().(GooglePlanManagement)
	if !ok {
		return nil, ErrPlanSigninDark
	}
	end, err := self.PlanEnd()
	if err != nil {
		return nil, err
	}
	me, member, err := end.who(origin)
	if err != nil {
		return nil, err
	}
	rows, err := management.Machines(ctx)
	if err != nil {
		return nil, ErrGooglePlanMachine
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, ErrGooglePlanOwner
	}
	now := self.clock.Now()
	if !GooglePlanOwnDevice(state, me.SidecarId, member, now) {
		return nil, ErrGooglePlanOwner
	}
	views, seen := []*GooglePlanMachineView{}, map[Id]bool{}
	for _, row := range rows {
		if !row.Valid() {
			return nil, ErrGooglePlanMachine
		}
		id, _ := googlePlanMachineId(row.MachineId)
		if seen[id] || !GooglePlanOwnDevice(state, id, member, now) || row.Enclave != configRowEnclave(state.SidecarRow(id)) {
			return nil, ErrGooglePlanOwner
		}
		seen[id] = true
		view := *row
		view.Local = id == me.SidecarId && !row.Enclave
		views = append(views, &view)
	}
	return views, nil
}

// Setup and sandbox changes target one exact host and live incarnation.
// Neither path takes a code, command or host label from the caller.
func (self *Sidecar) changeGoogleMachine(ctx context.Context, link GooglePlanLink, method string, args *DaemonPlanParams) (*GooglePlanChallenge, error) {
	management, ok := link.(GooglePlanManagement)
	id, valid := googlePlanMachineId(args.Host)
	if !ok || !valid || args.Code != "" || (method == DaemonMethodPlanSandbox) != (args.SandboxEnabled != nil) {
		return nil, ErrPlanSigninRefused
	}
	views, err := self.GooglePlanMachines(ctx, SidecarActConfirmed)
	if err != nil {
		return nil, err
	}
	for _, row := range views {
		if row.MachineId != args.Host || row.State == "unavailable" || row.State == "stopped" {
			continue
		}
		incarnation, _ := googlePlanMachineId(row.Incarnation)
		if method == DaemonMethodPlanSandbox {
			return &GooglePlanChallenge{Host: args.Host}, management.SetMachineSandbox(ctx, id, incarnation, *args.SandboxEnabled)
		}
		if method == DaemonMethodPlanSetup && row.Enclave && row.CanSetup {
			challenge, err := management.SetupMachine(ctx, id, incarnation)
			if err != nil {
				return nil, err
			}
			if !challenge.ValidFor(args.Host) {
				return nil, ErrPlanSigninRefused
			}
			return challenge, nil
		}
	}
	return nil, ErrGooglePlanMachine
}

// A response must belong to this exact machine. Only the verified Google
// page can be handed out. An install string is not an executable pin.
func (self *GooglePlanChallenge) ValidFor(host string) bool {
	if self == nil || self.Host != host || self.Install != "" {
		return false
	}
	if _, ok := googlePlanMachineId(host); !ok {
		return false
	}
	if self.NeedsCode {
		return googlePlanSignInUrl(self.Url)
	}
	return self.Url == ""
}

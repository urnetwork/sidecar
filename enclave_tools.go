//go:build !ios_extension && !sidecar_http && !js

// Only native callers with a current run can enter this device's
// tools. The network, member and vault all come from local authority.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
)

// A session is bound by the native loop or authenticated process
// adapter. It confers no person, admission or approval authority.
type EnclaveTools struct {
	core       *Sidecar
	store      *EnclaveSettingsStore
	place      *enclaveSettingsPlace
	scope      *MemberTeamScope
	run, agent Id
	live       func(context.Context) bool
	taint      func(context.Context, RunTaintReason) error
	lock       sync.Mutex
}

// Pin the same untagged member and device for the lifetime of one
// operation. An enclave cannot become a provisioning agent itself.
func (self *Sidecar) EnclaveTools(ctx context.Context, run, agent Id, live func(context.Context) bool, taint func(context.Context, RunTaintReason) error) (*EnclaveTools, error) {
	if self == nil || self.settings == nil || self.settings.Harness == nil || run == (Id{}) || live == nil || taint == nil || ctx.Err() != nil || !live(ctx) {
		return nil, ErrSidecarGateDenied
	}
	store, err := self.EnclaveSettingsStore()
	if err != nil || store == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	place, err := store.place()
	if err != nil || place == nil || place.memberId == (Id{}) || place.sidecarId == (Id{}) || place.vaultId == (Id{}) {
		return nil, ErrSidecarGateDenied
	}
	scope, err := self.CaptureMemberTeamScope(ctx, place.memberId)
	if err != nil || scope == nil || scope.owner.identity.SidecarId != place.sidecarId {
		return nil, ErrSidecarGateDenied
	}
	tools := &EnclaveTools{core: self, store: store, place: place, scope: scope, run: run, agent: agent, live: live, taint: taint}
	if tools.current(ctx) == nil {
		return nil, ErrSidecarGateDenied
	}
	return tools, nil
}

// Unknown, missing or contradictory taint can never qualify as a W
// call, and a missing run cannot have commands sent on its behalf.
func (self *EnclaveTools) current(ctx context.Context) *RunFile {
	if self == nil || self.live == nil || ctx.Err() != nil {
		return nil
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if !self.live(ctx) || !self.scope.Current() {
		return nil
	}
	place, err := self.store.place()
	if err != nil || place == nil || place.memberId != self.place.memberId || place.sidecarId != self.place.sidecarId || place.vaultId != self.place.vaultId {
		return nil
	}
	runs, err := self.core.Runs()
	if err != nil || runs == nil {
		return nil
	}
	current, err := runs.Get(self.run)
	if err != nil || current == nil || current.RunId != self.run || current.Tainted != (len(current.TaintReasons) != 0) || current.Tainted != runs.Tainted(self.run) || !slices.Equal(current.TaintReasons, runs.TaintReasons(self.run)) ||
		slices.Contains(current.TaintReasons, "") || slices.Contains(current.TaintReasons, RunTaintFileMissing) ||
		!self.scope.Current() || !self.live(ctx) || ctx.Err() != nil {
		return nil
	}
	return current
}

// A fresh operation requires the provider's current version, without
// grace, acknowledgment or a dialog initiated by an agent.
func (self *EnclaveTools) disclosure(ctx context.Context, provider string) (uint32, error) {
	if !enclaveLaunchWord(provider) {
		return 0, ErrEnclaveSettingsInvalid
	}
	check, err := self.core.ComputeDisclosureCheck()
	if err != nil || check == nil {
		return 0, ErrDisclosureRequired
	}
	id := "enclave:" + provider
	v, err := check.Check(ctx, id)
	if err != nil && !errors.Is(err, ErrDisclosureRequired) {
		return 0, err
	}
	if err != nil || v == nil || v.Id != id || v.Scope != ComputeDisclosureScopePerson || !v.Asks || v.Version == 0 ||
		provider == EnclaveProviderCathedral && v.Version < 2 || !v.Covered || v.Acknowledged < v.Version {
		refusal := &DisclosureRequiredError{Id: id, Scope: ComputeDisclosureScopePerson}
		if v != nil && v.Id == id {
			refusal.Version = v.Version
		}
		return 0, refusal
	}
	return v.Version, nil
}

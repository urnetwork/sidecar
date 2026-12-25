//go:build !ios_extension && !sidecar_http && !js

// QD-1415 selects another device of the current member by its unique
// signed name or its exact identifier. A roster entry grants no access.
package sidecar

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"
)

// A literal id always selects that id. A display label equal to the
// id of a different row makes the input ambiguous.
func harnessChooseDevice(rows []*RemoteHarnessView, selector string) (Id, error) {
	if selector == "" || strings.TrimSpace(selector) != selector || !utf8.ValidString(selector) ||
		strings.ContainsAny(selector, "/\\:\x00\r\n") {
		return Id{}, ErrRemoteHarnessUnavailable
	}
	literal, err := ParseId(selector)
	if err == nil && (literal == (Id{}) || literal.String() != selector) {
		return Id{}, ErrRemoteHarnessUnavailable
	}
	var id Id
	for _, row := range rows {
		if row == nil || row.Kind != "device" {
			return Id{}, ErrRemoteHarnessUnavailable
		}
		raw, ok := strings.CutPrefix(row.Id, "device:")
		current, valid := harnessWatchId(raw)
		if !ok || !valid {
			return Id{}, ErrRemoteHarnessUnavailable
		}
		if raw == selector || row.Name == selector {
			if id != (Id{}) || err == nil && current != literal {
				return Id{}, ErrRemoteHarnessUnavailable
			}
			id = current
		}
	}
	if id == (Id{}) {
		return Id{}, ErrRemoteHarnessUnavailable
	}
	return id, nil
}

// Whether the person has another computer in this network that may be asked to run work: a listing's reading, which asks
// none of them whether it answers. False where that can't be read.
func (self *Sidecar) hasOtherComputer(ctx context.Context) bool {
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if identity == nil || err != nil || state.NetworkId() != identity.NetworkId {
		return false
	}
	member, ok := configRowMember(state.SidecarRow(identity.SidecarId))
	if !ok {
		return false
	}
	rows, err := self.remoteHarnessViews(ctx, self.CaptureMemberTeamScope, member)
	return err == nil && 0 < len(rows)
}

// Derive the target locally from a verified roster. Never resolve a
// requested grant to another member or infer a name from remote input.
func (self *Sidecar) harnessDeviceTarget(ctx context.Context, capture memberTeamScopeCapture, selector string) (HarnessDeviceTarget, error) {
	var none HarnessDeviceTarget
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if _, run := HarnessCallFromContext(ctx); run || identity == nil || err != nil || state.NetworkId() != identity.NetworkId {
		return none, ErrRemoteHarnessUnavailable
	}
	member, ok := configRowMember(state.SidecarRow(identity.SidecarId))
	if !ok {
		return none, ErrRemoteHarnessUnavailable
	}
	rows, err := self.remoteHarnessViews(ctx, capture, member)
	if err != nil {
		return none, err
	}
	id, err := harnessChooseDevice(rows, selector)
	if err != nil {
		return none, err
	}
	target, err := self.currentHarnessDevice(ctx, capture, identity.SidecarId, id)
	if err != nil || target.Network != identity.NetworkId || target.Member != member ||
		selector != id.String() && selector != target.Name {
		return none, ErrRemoteHarnessUnavailable
	}
	if latest, err := self.verifiedConfigState(); err != nil || latest != state {
		return none, ErrRemoteHarnessUnavailable
	}
	return target, nil
}

// A continuation and an attachment require the same current own-device
// permission, independently of any requested grants.
func (self *Sidecar) deviceManagementAllowed(ctx context.Context, capture memberTeamScopeCapture, target HarnessDeviceTarget) bool {
	current, err := self.currentHarnessDevice(ctx, capture, target.Caller, target.Device)
	if err != nil || current != target {
		return false
	}
	state, err := self.verifiedConfigState()
	if err != nil || state.NetworkId() != target.Network {
		return false
	}
	acl, err := state.Acl()
	at := time.UnixMilli(max(state.TimeMs(), clockOrReal(self.clock).Now().UnixMilli()))
	return err == nil && acl.AllowsDeviceHarnessAttach(AclSidecarSubject(target.Caller), AclSidecarSubject(target.Device), "agent", at)
}

//go:build !ios_extension && !sidecar_http && !js

// The device candidates for the native remote Harness list (§7.10, QD-1415 and QD-1416).
// A registration alone says nothing about an answering daemon or permission to attach.
package sidecar

import (
	"context"
	"crypto/ed25519"
	"maps"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only the id identifies a target. The optional name is untrusted display text.
type remoteHarnessDevice struct {
	Id    string
	Name  string
	Kind  string
	State string
}

// Reads the enrolled member's other devices from one verified config, without probing.
// A changed enrollment or signed head invalidates the entire result, including an empty list.
func (self *Sidecar) remoteHarnessDevices(ctx context.Context, expectedMemberId Id) ([]remoteHarnessDevice, error) {
	scope, err := self.CaptureMemberTeamScope(ctx, expectedMemberId)
	if err != nil {
		return nil, err
	}
	state := scope.state
	var names map[Id]string
	if named, head, ok := self.computeConfigHead(); ok && named == state {
		table, err := head.Names()
		if err != nil {
			return nil, err
		}
		// Duplicate labels take their suffix in admission order across the whole network.
		names, err = ConfigNames(table, slices.Collect(maps.Values(state.sidecars)), state.TeamScopeLabels())
		if err != nil {
			return nil, err
		}
	}

	// Registration expiry advances between entries, even while the replica is offline.
	nowMs := max(state.TimeMs(), self.clock.Now().UnixMilli())
	devices := map[Id]bool{}
	for _, key := range state.MemberKeys(expectedMemberId) {
		if key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_SSH || key.GetAlg() != bridge.KeyAlg_KEY_ALG_SSH_ED25519 ||
			len(key.GetPublicKey()) != ed25519.PublicKeySize || key.GetRevokedAt() != 0 || key.GetNotAfter() <= nowMs ||
			state.CascadeVoids(key.GetSigner(), key.GetAt()) {
			continue
		}
		sidecarId, err := IdFromBytes(key.GetSigner())
		if err != nil || sidecarId == scope.owner.identity.SidecarId || devices[sidecarId] {
			continue
		}
		row, standing := state.standingSidecar(sidecarId, nowMs)
		memberId, untagged := configRowMember(row)
		if !standing || !untagged || memberId != expectedMemberId || state.Suspended(sidecarId) {
			continue
		}
		devices[sidecarId] = true
	}

	rows := make([]remoteHarnessDevice, 0, len(devices))
	for _, id := range slices.SortedFunc(maps.Keys(devices), Id.Cmp) {
		rows = append(rows, remoteHarnessDevice{
			Id: "device:" + id.String(), Name: names[id], Kind: "device", State: "unknown",
		})
	}
	if !scope.Current() {
		return nil, ErrMemberTeamScopeRefused
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}

//go:build !ios_extension && !sidecar_http

// The device candidates for the member’s remote Harness list (§7.10, QD-1415 and QD-1416), and the views the sdk's
// RemoteHarnesses() answers for them.
// A registration alone says nothing about an answering daemon or permission to attach.
package sidecar

import (
	"context"
	"crypto/ed25519"
	"maps"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An unobserved candidate grants no permission to attach.
const RemoteHarnessReachUnknown = "unknown"

// One remote Harness the member's apps list (§7.10, §15.3's RemoteHarnesses()), as the sdk answers it.
type RemoteHarnessView struct {
	// The sdk's harness parameter, device:<sidecar id> (QD-1415). The only identifier of the target.
	Id string `json:"id"`
	// Untrusted display text from the signed config's names. Empty while those names are not verified.
	Name string `json:"name"`
	// A device or an agents' enclave.
	Kind string `json:"kind"`
	// Unknown until an admitted observation answers (QD-1416).
	State string `json:"state"`
	// Whether this device may attach under the current rule.
	Reach string `json:"reach"`
	// The Sidecar inside an enclave, once its admission is verified: a session that it holds names it by this. Empty for a
	// device, whose Id has it.
	SidecarId string `json:"sidecar_id,omitempty"`
	// An enclave's pill, and that its switch is off (EnclaveSummary).
	Tier    ModelTier `json:"tier,omitempty"`
	TierOff bool      `json:"tier_off,omitempty"`
}

// The expected member's other devices with a live SSH key, from one verified config, in sidecar id order, and on a
// Community island the devices it is paired with whose key is known (D-ACL-29). It probes nothing. A changed enrollment or signed head during the read refuses the whole list
// (ErrMemberTeamScopeRefused), as does a member other than this device's.
func (self *Sidecar) RemoteHarnessesForMember(ctx context.Context, expectedMemberId Id) ([]*RemoteHarnessView, error) {
	return self.remoteHarnessViews(ctx, self.CaptureMemberTeamScope, expectedMemberId)
}

// RemoteHarnessesForMember over the member scope that capture gives.
func (self *Sidecar) remoteHarnessViews(ctx context.Context, capture memberTeamScopeCapture, expectedMemberId Id) ([]*RemoteHarnessView, error) {
	devices, err := self.remoteHarnessDevices(ctx, capture, expectedMemberId)
	if err != nil {
		return nil, err
	}
	views := make([]*RemoteHarnessView, 0, len(devices))
	for _, device := range devices {
		views = append(views, &RemoteHarnessView{
			Id: device.Id, Name: device.Name, Kind: device.Kind, State: device.State, Reach: RemoteHarnessReachUnknown,
		})
	}
	return views, nil
}

// Only the id identifies a target. The optional name is untrusted display text.
type remoteHarnessDevice struct {
	Id    string
	Name  string
	Kind  string
	State string
}

// Reads the enrolled member's other devices from one verified config, without probing.
// A changed enrollment or signed head invalidates the entire result, including an empty list.
func (self *Sidecar) remoteHarnessDevices(ctx context.Context, capture memberTeamScopeCapture, expectedMemberId Id) ([]remoteHarnessDevice, error) {
	scope, err := capture(ctx, expectedMemberId)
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
	devices := remoteHarnessDeviceIds(state, scope.owner.identity.SidecarId, expectedMemberId, self.clock.Now().UnixMilli(), self.PairedSshKeys())

	rows := make([]remoteHarnessDevice, 0, len(devices))
	for _, id := range slices.SortedFunc(maps.Keys(devices), Id.Cmp) {
		rows = append(rows, remoteHarnessDevice{
			Id: "device:" + id.String(), Name: names[id], Kind: "device", State: "unknown",
		})
	}
	// A lock other work holds for a moment says nothing of the scope: the list waits for it and reads again.
	if err := scope.withCurrent(nil); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}

// The member's other standing devices with a live SSH key under state, at nowMs or the state's own time past it, and
// the paired devices of that member whose stated key stands.
func remoteHarnessDeviceIds(state *ConfigState, callerId Id, memberId Id, nowMs int64, paired []*PairedSshKey) map[Id]bool {
	nowMs = max(state.TimeMs(), nowMs)
	devices := map[Id]bool{}
	for _, key := range state.MemberKeys(memberId) {
		if key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_SSH || key.GetAlg() != bridge.KeyAlg_KEY_ALG_SSH_ED25519 ||
			len(key.GetPublicKey()) != ed25519.PublicKeySize || key.GetRevokedAt() != 0 || key.GetNotAfter() <= nowMs ||
			state.CascadeVoids(key.GetSigner(), key.GetAt()) {
			continue
		}
		sidecarId, err := IdFromBytes(key.GetSigner())
		if err != nil || sidecarId == callerId || devices[sidecarId] {
			continue
		}
		row, standing := state.standingSidecar(sidecarId, nowMs)
		rowMemberId, untagged := configRowMember(row)
		if !standing || !untagged || rowMemberId != memberId || state.Suspended(sidecarId) {
			continue
		}
		devices[sidecarId] = true
	}
	for _, key := range paired {
		row := state.SidecarRow(key.SidecarId)
		rowMemberId, untagged := configRowMember(row)
		owner, live := sshPairedOwner(state, paired, key.PublicKey, nowMs)
		if live && owner == key.SidecarId && untagged && rowMemberId == memberId && key.SidecarId != callerId {
			devices[key.SidecarId] = true
		}
	}
	return devices
}

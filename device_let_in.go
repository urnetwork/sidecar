// What let a device into the network, as the log says it (DESIGN §7.8, §7.9): the network's own beginning, another device
// of the same person, somebody of the Team, or an auth key that lets devices in without a question.
//
//	who     the member whose device signed the admission, or the statement that a key's devices are let in by. No server
//	        says any of it
//	names   the address and the role's name are the config head's (device_let_in_names.go), "" where this device doesn't
//	        hold it
//	silence nil where the log can't tell: a device that a recovery code let in, one whose signer has left the rows, a
//	        network that lets its people's devices in by itself

package sidecar

import (
	"bytes"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// DeviceLetIn.Way.
const (
	DeviceLetInFirst  = "first"
	DeviceLetInOwn    = "own"
	DeviceLetInPerson = "person"
	DeviceLetInKey    = "key"
)

// What let a device in.
type DeviceLetIn struct {
	Way string `json:"way"`
	// person and key: who let it in, or made the key
	MemberId *Id    `json:"member_id,omitempty"`
	Person   string `json:"person,omitempty"`
	// key: the name that the network's admins gave it, the role that its devices take, and the statement it lets them
	// in by
	KeyName      string `json:"key_name,omitempty"`
	Role         string `json:"role,omitempty"`
	DelegationId []byte `json:"delegation_id,omitempty"`
	// key: it can still let devices in
	KeyStands bool `json:"key_stands,omitempty"`
	// ms since the epoch, 0 where the log doesn't say
	AtMs int64 `json:"at_ms,omitempty"`
}

// The member of the sidecar that a row's signer names, false for a recovery key, a delegation or a sidecar that has no
// row any more.
func (self *ConfigState) signerMember(signer []byte) (Id, bool) {
	sidecarId, err := IdFromBytes(signer)
	if err != nil {
		return Id{}, false
	}
	return configRowMember(self.SidecarRow(sidecarId))
}

// What let the row's device in, without names; nil where the log can't tell. nowMs says whether a key still lets others
// in.
func (self *ConfigState) deviceLetIn(row *bridge.SidecarRow, nowMs int64) *DeviceLetIn {
	if row == nil {
		return nil
	}
	letIn := &DeviceLetIn{AtMs: row.GetAdmittedTimeMs()}
	if len(row.GetDelegationId()) != 0 {
		delegation := self.Delegation(row.GetDelegationId())
		if delegation == nil || ConfigDelegationRowForwards(delegation) || configDelegationRowGoApp(delegation) {
			return nil
		}
		letIn.Way, letIn.DelegationId = DeviceLetInKey, bytes.Clone(row.GetDelegationId())
		letIn.KeyStands = configDelegationSigns(delegation, nowMs) == nil && delegation.GetAdmissions() < delegation.GetMaxAdmits()
		if memberId, ok := self.signerMember(delegation.GetSigner()); ok {
			letIn.MemberId = &memberId
		}
		return letIn
	}
	if slices.ContainsFunc(row.GetAdmissionSigners(), func(signer []byte) bool { return bytes.Equal(signer, row.GetSidecarId()) }) {
		letIn.Way = DeviceLetInFirst
		return letIn
	}
	own, untagged := configRowMember(row)
	for _, signer := range row.GetAdmissionSigners() {
		memberId, ok := self.signerMember(signer)
		switch {
		case !ok:
		case untagged && memberId == own:
			return &DeviceLetIn{Way: DeviceLetInOwn, AtMs: letIn.AtMs}
		case letIn.MemberId == nil:
			letIn.Way, letIn.MemberId = DeviceLetInPerson, &memberId
		}
	}
	if letIn.Way == "" {
		return nil
	}
	return letIn
}

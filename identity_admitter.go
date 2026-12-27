//go:build !ios_extension && !sidecar_http

// Who lets a person's new device in, by a verified state of the network's log: asked after lost keys, before the device
// starts over (identity_start_over_admission.go), and while all is well, to warn of an only device
// (identity_only_device.go).

package sidecar

import "time"

// Who lets in a new device.
type SidecarAdmitter string

const (
	// The log was not read whole.
	SidecarAdmitterUnknown SidecarAdmitter = "unknown"
	// No other device is in that may sign, and the member has no recovery code in effect.
	SidecarAdmitterNobody SidecarAdmitter = "nobody"
	// The network's store is this device's own (Community), which it begins again.
	SidecarAdmitterItself SidecarAdmitter = "itself"
	// Another device of the same person, alone.
	SidecarAdmitterDevice SidecarAdmitter = "device"
	// Devices of others: an admin's, or k of n for an AdminSet member's.
	SidecarAdmitterAdmin SidecarAdmitter = "admin"
	// The person's recovery code and nothing else.
	SidecarAdmitterCode SidecarAdmitter = "code"
)

// How a new device comes in, one that starts over too.
type SidecarStartOverAdmission struct {
	By SidecarAdmitter
	// The person's recovery code lets it in by itself, whoever else can.
	Code bool
	// Devices of others let it in only together with the recovery code.
	CodeNeeded bool
	// How long after the code is typed; zero for at once.
	CodeWait time.Duration
}

// The answer now for a device that starts over, at a state that was read whole and names the lost one.
func startOverAdmissionAt(state *ConfigState, memberId Id, lostId Id, now time.Time) *SidecarStartOverAdmission {
	if state.SidecarRow(lostId) == nil {
		return &SidecarStartOverAdmission{By: SidecarAdmitterUnknown}
	}
	return newDeviceAdmissionAt(state, memberId, lostId, now)
}

// The answer for a device of memberId's that isn't in yet: the log's own rule (AdmissionSigning) asked of every device but
// withoutId. That rule counts no device that was revoked, parked or suspended, whose member left, or that is let in for a
// time only. now is the log's time, which an Owner's code may need (codeAloneFrom) while a quiet log gets no entry.
func newDeviceAdmissionAt(state *ConfigState, memberId Id, withoutId Id, now time.Time) *SidecarStartOverAdmission {
	member := state.Member(memberId)
	if _, err := state.Acl(); err != nil || member == nil {
		return &SidecarStartOverAdmission{By: SidecarAdmitterUnknown}
	}
	answer := &SidecarStartOverAdmission{By: SidecarAdmitterNobody}
	protected := state.memberProtected(memberId)
	needed := 1
	if protected {
		needed, _ = state.Threshold()
	}
	// any id the log doesn't hold stands for the new device
	newId := NewId()
	own, others := false, map[Id]bool{}
	for _, sidecarId := range state.SidecarIds() {
		if sidecarId == withoutId || !state.AdmissionSigning(sidecarId, newId, memberId).Counts {
			continue
		}
		if signerId, untagged := configRowMember(state.SidecarRow(sidecarId)); untagged && signerId == memberId {
			own = true
		} else if untagged {
			others[signerId] = true
		}
	}
	// the code of somebody suspended, who holds rights, signs nothing
	coded := state.CurrentBinding(memberId) != nil &&
		(!protected || state.recoveryKeySigns(ConfigSigner{Kind: ConfigSignerRecovery, MemberId: memberId, RecoveryKeySha256: member.GetRecoveryKeySha256()}))
	switch {
	case !coded:
	case protected:
		// the key counts as its member after the window, so it is enough where one signature is, and for an Owner
		answer.CodeWait = DefaultConfigRecoverySettings().Window
		answer.Code = state.codeAlone(memberId, now.UnixMilli())
	default:
		answer.Code = state.SelfAdmit()
	}
	// members count, not devices, and the code counts as the member its own device does
	signatureCount := len(others)
	if own {
		signatureCount += 1
	}
	switch {
	case own && needed == 1:
		answer.By = SidecarAdmitterDevice
	case needed <= signatureCount:
		answer.By = SidecarAdmitterAdmin
	case answer.Code:
		answer.By = SidecarAdmitterCode
	case coded && !own && 0 < len(others) && needed == signatureCount+1:
		answer.By, answer.CodeNeeded = SidecarAdmitterAdmin, true
	}
	return answer
}

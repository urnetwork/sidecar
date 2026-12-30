//go:build !ios_extension && !sidecar_http

// Both the listener and the account audience consult the same pinned
// membership evidence. Network membership alone is insufficient (QD-1984).
package sidecar

import (
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The serving member and the only scope the device currently holds.
// An agents' enclave requires its sponsor's consent and an active lease.
type ProgramShareEvidence struct {
	Member Id
	Mode   protocol.ProgramsShareMode
	Scope  AclScope
	Scoped bool
}

// Each verified consent check includes the original device and member,
// or the sponsor's admission and its validity interval for an enclave.
func (self *AclGateSnapshot) ProgramShareEvidence(network, device Id, now time.Time) *ProgramShareEvidence {
	if self == nil || self.Config == nil || self.Acl == nil || network == (Id{}) || device == (Id{}) ||
		self.Config.NetworkId() != network {
		return nil
	}
	row := self.Config.SidecarRow(device)
	if row == nil || row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY|bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) != 0 {
		return nil
	}
	member, err := IdFromBytes(row.GetMemberId())
	if err != nil || !self.Acl.EvsMember(device, member, now) {
		return nil
	}
	scope, scoped := self.Config.TeamScopeForDevice(device)
	return &ProgramShareEvidence{Member: member, Scope: scope, Scoped: scoped, Mode: ProgramsShareOfRows(self.Acl.ComputeRows())}
}

// A retained island host requires proof of the historical binding. A
// hosted projection alone only proves the current member-derived host.
func (self *ProgramShareEvidence) Holds(host string) bool {
	return self != nil && self.HoldsMade(host, &ProgramShareHostOrigin{MemberId: self.Member})
}

// Whether the member's host is the one made from origin, which the
// device's current statement gives (CheckProgramShareClaim).
func (self *ProgramShareEvidence) HoldsMade(host string, origin *ProgramShareHostOrigin) bool {
	if self == nil || origin == nil || origin.MemberId != self.Member ||
		ProgramsShareModeOf(self.Mode) == protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF {
		return false
	}
	label, err := origin.label()
	if err != nil {
		return false
	}
	expected, err := ProgramShareScopedHost(label, self.Scope, self.Scoped, self.Member)
	return err == nil && host == expected
}

// A local availability check for reviews, listings and the page host:
// whether a device of member's can prove host, made on the island of
// storeGenesis or, with none, of the member alone. The edge independently
// enforces the current scope, the statement and device consent.
func programShareHostProved(member Id, host string, storeGenesis []byte) bool {
	return (&ProgramShareHostOrigin{MemberId: member, StoreGenesis: storeGenesis}).made(host)
}

// Devices (CORE-M3-02, D-CORE-20, §5.4): this member's admitted sidecars as `ur devices` and §18.5's GetDevices list
// them, and what §5.6's device revocation reads of §7.9's verified state beyond SidecarAuthority's own methods.
//
// Every fact is the log's, read through the installed authority, never re-derived here (C-01): a device is a sidecar
// whose untagged admission names this sidecar's member, page Workers and quick burners, parked, stale and
// admin-admitted ones included, revoked tombstones too; its State is revoked, parked, pending (a Suspend holds it,
// as while its revocation awaits cosigns), stale or live. LastChange and stale are a browser's alone: when it last ran,
// and that this is stale_leaf_days ago (identity_worker_use.go). They come in after the first list, which says so with a
// SidecarEventState; until then no row is stale and every LastChange is zero.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// MemberDevice.State's values.
const (
	MemberDeviceLive    = "live"
	MemberDevicePending = "pending"
	MemberDeviceParked  = "parked"
	MemberDeviceStale   = "stale"
	MemberDeviceRevoked = "revoked"
)

// §5.4's FAILED_PRECONDITION of Devices, PreviewDeviceRevoke and RevokeDevice: this sidecar is Locked or Unenrolled,
// or holds no identity.
var ErrSidecarDevicesPrecondition = errors.New("FAILED_PRECONDITION: this sidecar is locked or unenrolled")

// What §5.6's device list and revocation read of §7.9's state beyond SidecarAuthority: TEAM's adapter answers each
// from ConfigState, and sidecartest.FakeAuthority as a test sets it. Optional beside SidecarAuthority, as C-10 fixes
// that interface's methods; an authority without it lists devices with no suspension or time, and revokes nothing
// (REVOKE_NOT_CAPABLE), since whether this device is approval-capable and unsuspended is then unknown.
type SidecarRevokeAuthority interface {
	// §16.6's approval-capable device at the newest state: consented, untagged, not ephemeral, not read_only and not
	// suspended (AclState.ApprovalCapable).
	ApprovalCapable(sidecarId Id) bool
	// Whether an active Suspend stops the sidecar: its own, or its person's for an untagged one (ConfigState.Suspended).
	Suspended(sidecarId Id) bool
	// The counted signatures a SidecarRevoke of targetId needs: 1, or k for an AdminSet member's device (§7.9's
	// authority and counted rows).
	RevokeSignatures(targetId Id) int
	// Every presence or SSH key the sidecar registered that is still registered (KeyRow.signer), by key_id.
	RegisteredKeys(sidecarId Id) []*bridge.KeyRow
	// api's time for entry n, from the retained entries, and the Genesis's for 0, where the network's first device was
	// admitted; false for one not retained.
	EntryTime(n uint64) (time.Time, bool)
}

// Why the log says a device was revoked, "" while it stands.
func memberDeviceRevokeReason(row *bridge.SidecarRow) string {
	if row.GetRevokedAt() == 0 {
		return ""
	}
	switch row.GetRevokeReason() {
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST:
		return DeviceRevokeLost
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED:
		return "removed"
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE:
		return DeviceRevokeCompromise
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED:
		return "unpaired"
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED:
		return "reaped"
	}
	return ""
}

// The devices' names an authority's config head gives (§7.7). Optional beside SidecarAuthority: one without it names none.
type SidecarClientNameAuthority interface {
	// The client name of each sidecar that has one; empty while this device holds no config head.
	ClientNames() map[Id]string
}

// The state the log gives a device's row, before a browser's last use speaks.
func memberDeviceState(admission *AclSidecar, suspended bool) string {
	switch {
	case admission.Row.GetRevokedAt() != 0:
		return MemberDeviceRevoked
	case admission.Row.GetParkedAt() != 0:
		return MemberDeviceParked
	case suspended:
		return MemberDevicePending
	}
	return MemberDeviceLive
}

// Whether this sidecar is past Locked and Unenrolled and holds an identity: what §5.6's device calls need.
func (self *Sidecar) devicesReady() (*SidecarIdentity, error) {
	state := func() SidecarState {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.lifecycle.state
	}()
	identity := self.currentIdentity()
	if identity == nil || state == SidecarStateLocked || state == SidecarStateUnenrolled {
		return nil, ErrSidecarDevicesPrecondition
	}
	return identity, nil
}

// The devices this member set up that api says wait to be let in, newest first, less each the log names already: what a
// person picks one of for OpenDeviceAdmission. None on a device that is not in itself, and on a tagged one, which has
// no member. Errors are Devices' and api's.
func (self *Sidecar) WaitingDevices(ctx context.Context) ([]*SidecarWaitingDevice, error) {
	identity, err := self.devicesReady()
	if err != nil {
		return nil, err
	}
	authority := self.authority()
	if authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	if own := authority.Admission(identity.SidecarId); own == nil || own.Row == nil || 0 < len(own.TagIds) {
		return []*SidecarWaitingDevice{}, nil
	}
	devices, err := self.sidecarApi.Waiting(ctx)
	if err != nil {
		return nil, err
	}
	// the log may have moved while api answered
	if authority = self.authority(); authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	return slices.DeleteFunc(devices, func(device *SidecarWaitingDevice) bool {
		return device.SidecarId == identity.SidecarId ||
			sidecarAdmissionSettled(authority, &sidecarApprovalRecord{Kind: SidecarApprovalAdmission, SidecarId: &device.SidecarId})
	}), nil
}

// This member's admitted sidecars, this one first, then by admission position and id. ErrSidecarDevicesPrecondition
// while Locked or Unenrolled; ErrSidecarActNoAuthority while no verified state is installed. A tagged sidecar has no
// member's devices and lists itself alone.
func (self *Sidecar) Devices() ([]MemberDevice, error) {
	identity, err := self.devicesReady()
	if err != nil {
		return nil, err
	}
	authority := self.authority()
	if authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	own := authority.Admission(identity.SidecarId)
	if own == nil || own.Row == nil {
		return []MemberDevice{}, nil
	}
	revokes, _ := authority.(SidecarRevokeAuthority)
	names, letIn := self.deviceNames(), self.deviceLetIns()
	device := func(admission *AclSidecar) MemberDevice {
		sidecarId, _ := IdFromBytes(admission.Row.GetSidecarId())
		memberDevice := MemberDevice{
			SidecarId:    sidecarId,
			Name:         names[sidecarId],
			This:         sidecarId == identity.SidecarId,
			ReadOnly:     sidecarIsPageWorker(admission.Row.GetCapabilities()),
			Ephemeral:    admission.Ephemeral,
			CanApprove:   revokes != nil && revokes.ApprovalCapable(sidecarId),
			State:        memberDeviceState(admission, revokes != nil && revokes.Suspended(sidecarId)),
			RevokeReason: memberDeviceRevokeReason(admission.Row),
			LetIn:        letIn(admission.Row),
		}
		if admittedTimeMs := admission.Row.GetAdmittedTimeMs(); 0 < admittedTimeMs {
			// the row's time stands whatever entries this device keeps, which are its newest days' alone
			memberDevice.AdmittedAt = time.UnixMilli(admittedTimeMs)
		} else if revokes != nil {
			if admittedAt, ok := revokes.EntryTime(admission.Row.GetAdmittedAt()); ok {
				memberDevice.AdmittedAt = admittedAt
			}
		}
		memberDevice.KeepsFilesFrom = deviceKeepsFromTime(authority, sidecarId)
		return memberDevice
	}
	if 0 < len(own.TagIds) {
		return []MemberDevice{device(own)}, nil
	}
	admissions := []*AclSidecar{}
	for _, admission := range authority.MemberDevices(own.MemberId) {
		if admission != nil && admission.Row != nil && len(admission.TagIds) == 0 {
			admissions = append(admissions, admission)
		}
	}
	slices.SortStableFunc(admissions, func(a *AclSidecar, b *AclSidecar) int {
		if a.Row.GetAdmittedAt() != b.Row.GetAdmittedAt() {
			if a.Row.GetAdmittedAt() < b.Row.GetAdmittedAt() {
				return -1
			}
			return 1
		}
		return slices.Compare(a.Row.GetSidecarId(), b.Row.GetSidecarId())
	})
	devices := []MemberDevice{device(own)}
	pageIds := []Id{}
	for _, admission := range admissions {
		if memberDevice := device(admission); !memberDevice.This {
			devices = append(devices, memberDevice)
			if sidecarRunsInPage(admission.Row.GetCapabilities()) && admission.Row.GetRevokedAt() == 0 {
				pageIds = append(pageIds, memberDevice.SidecarId)
			}
		}
	}
	self.setWorkerUses(devices, pageIds)
	return devices, nil
}

// SidecarRevokeAuthority over ConfigState: §16.6's approval-capable device, ACL's predicate.
func (self *ConfigAuthority) ApprovalCapable(sidecarId Id) bool {
	state := self.state()
	if state == nil {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl.ApprovalCapable(sidecarId)
}

// SidecarRevokeAuthority over ConfigState: whether an active Suspend names the sidecar.
func (self *ConfigAuthority) Suspended(sidecarId Id) bool {
	state := self.state()
	return state != nil && state.Suspended(sidecarId)
}

// SidecarRevokeAuthority over ConfigState: k for a device of an AdminSet member, or of one who holds a right that changes
// the network, whose revocation needs authority
// (ConfigState.revokeSigners), else 1.
func (self *ConfigAuthority) RevokeSignatures(targetId Id) int {
	state := self.state()
	if state == nil {
		return 1
	}
	memberId, untagged := configRowMember(state.SidecarRow(targetId))
	if untagged && state.memberManages(memberId) {
		k, _ := state.Threshold()
		return k
	}
	return 1
}

// SidecarProposalAuthority over ConfigState: whether the signer alone falls short of what the log asks for a device's
// revocation (RevokeSignatures), or for the recovery code of a member who is an AdminSet member or holds rights
// (configCheckRecoveryBinding), so that the statement goes as a proposal that others sign too. false for every other
// type, whose acts plan their own signatures.
func (self *ConfigAuthority) ProposalRequired(statement *SidecarStatement) bool {
	state := self.client.State()
	if state == nil || statement == nil {
		return false
	}
	switch statement.Type {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		revoke := &bridge.SidecarRevoke{}
		if proto.Unmarshal(statement.Body, revoke) != nil {
			return false
		}
		targetId, err := IdFromBytes(revoke.GetSidecarId())
		return err == nil && 1 < self.RevokeSignatures(targetId)
	case bridge.SignedType_SIGNED_RECOVERY_BIND, bridge.SignedType_SIGNED_RECOVERY_REBIND:
		var body proto.Message = &protocol.RecoveryBind{}
		if statement.Type == bridge.SignedType_SIGNED_RECOVERY_REBIND {
			body = &protocol.RecoveryRebind{}
		}
		if proto.Unmarshal(statement.Body, body) != nil {
			return false
		}
		memberBytes, _, _, _, _ := configRecoveryBindingFields(body)
		memberId, err := IdFromBytes(memberBytes)
		signers := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: statement.SignerId}}
		return err == nil && state.memberProtected(memberId) && !state.authorityAt(signers, ConfigTargets{}, state.TimeMs())
	}
	return false
}

// SidecarRevokeAuthority over ConfigState: the registered keys whose KeyRow names the sidecar as signer, by key_id.
func (self *ConfigAuthority) RegisteredKeys(sidecarId Id) []*bridge.KeyRow {
	keys := []*bridge.KeyRow{}
	state := self.state()
	if state == nil {
		return keys
	}
	for _, key := range state.keys {
		if key.GetRevokedAt() == 0 && slices.Equal(key.GetSigner(), sidecarId.Bytes()) {
			keys = append(keys, proto.Clone(key).(*bridge.KeyRow))
		}
	}
	slices.SortFunc(keys, func(a *bridge.KeyRow, b *bridge.KeyRow) int {
		return slices.Compare(a.GetKeyId(), b.GetKeyId())
	})
	return keys
}

// When the network was founded, by its Genesis: the admission time of its first device, whose row carries none. False
// before a state stands.
func (self *ConfigState) genesisTime() (time.Time, bool) {
	if self == nil || self.genesis.GetTimeMs() == 0 {
		return time.Time{}, false
	}
	return time.UnixMilli(self.genesis.GetTimeMs()), true
}

// SidecarRevokeAuthority over the client's retained entries: api's time for entry n. It waits for no follow, so the list
// of devices shows while the log's holder is away.
func (self *ConfigAuthority) EntryTime(n uint64) (time.Time, bool) {
	if n == 0 {
		return self.state().genesisTime()
	}
	log := self.client.configLog.Load()
	if log == nil {
		return time.Time{}, false
	}
	for _, kept := range log.keptEntries() {
		if kept.n == n {
			return time.UnixMilli(kept.entry.GetTimeMs()), true
		}
	}
	if timeMs, ok := log.heldEntryTimeMs(n); ok {
		return time.UnixMilli(timeMs), true
	}
	return time.Time{}, false
}

// SidecarAuthorityEntries over the client's retained entries and the state's replay ring.
func (self *ConfigAuthority) EntryCarries(n uint64, statementId []byte) bool {
	if len(statementId) != sha256.Size {
		return false
	}
	self.client.followLock.Lock()
	defer self.client.followLock.Unlock()
	log := self.client.configLog.Load()
	return log != nil && log.entryCarries(n, [sha256.Size]byte(statementId))
}
